"""scripts/plan_run.py: the plan of a run from the project's checkout, base and head."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "plan_run.py"
FILTERS = "backend:\n  patterns: ['^src/']\ndocs:\n  patterns: ['^docs/']\n"
BACKEND = ("lint", "unit-tests", "migration-lint", "integration-tests")
OVERRIDE = """\
- gate: api-compatibility
  context: pull_request
  mode: advisory
  reason: r
  owner: o
  expires: {day}
  adr: docs/adr/1.md
"""


def git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
    name = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    done = subprocess.run(
        ["git", *name, "-C", str(repo), *args], env=env, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def commit(repo: Path, files: dict[str, str | None]) -> str:
    for name, text in files.items():
        path = repo / name
        if text is None:
            path.unlink()
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "x")
    return git(repo, "rev-parse", "HEAD")


BASE = {
    "project.yaml": "name: x\n",
    ".github/changes.yml": FILTERS,
    "alembic.ini": "[alembic]\n",
    "src/a.py": "1\n",
}


@pytest.fixture
def project(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    return repo


def run(
    repo,
    tmp_path,
    event="pull_request",
    base="",
    ref="main",
    code=0,
    merged="false",
    at=None,
    **more,
):
    out, summary = tmp_path / "out", tmp_path / "summary"
    out.write_text("")
    env = {
        **os.environ,
        "EVENT_NAME": event,
        "BASE_SHA": base,
        "BASE_REF": ref,
        "REF": at or "refs/heads/main",
        "MERGED": merged,
        "DEFAULT_BRANCH": "main",
        "GITHUB_OUTPUT": str(out),
        "GITHUB_STEP_SUMMARY": str(summary),
        **more,
    }
    done = subprocess.run(
        [sys.executable, str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True
    )
    assert done.returncode == code, done.stdout + done.stderr
    found = dict(line.split("=", 1) for line in out.read_text().splitlines())
    if code:
        assert found == {}
        return done
    return json.loads(found["plan"]), json.loads(found["changes"])


def pr(project, tmp_path, base_files, head_files, **kwargs):
    base = commit(project, base_files)
    commit(project, head_files)
    return run(project, tmp_path, base=base, **kwargs)


def off(plan):
    return {g: c["reason"] for g, c in plan["gates"].items() if g in BACKEND and c["mode"] == "off"}


def test_a_change_of_the_backend_keeps_its_gates(project, tmp_path):
    plan, changes = pr(project, tmp_path, BASE, {"src/a.py": "2\n"})
    assert plan["context"] == "pull_request" and changes == {"backend": True, "docs": False}
    assert off(plan) == {}
    assert "Gate plan" in (tmp_path / "summary").read_text()


def test_an_unchanged_backend_switches_its_gates_off(project, tmp_path):
    plan, changes = pr(project, tmp_path, BASE, {"docs/a.md": "x\n"})
    assert changes == {"backend": False, "docs": True}
    assert off(plan) == dict.fromkeys(BACKEND, "paths-unchanged")


def test_main_runs_everything(project, tmp_path):
    commit(project, BASE)
    plan, changes = run(project, tmp_path, event="push")
    assert plan["context"] == "main" and changes == {"backend": True, "docs": True}
    assert off(plan) == {}


def origin_main(repo, sha):
    git(repo, "update-ref", "refs/remotes/origin/main", sha)


def test_a_pull_request_to_another_branch_runs_everything(project, tmp_path):
    base = commit(project, BASE)
    origin_main(project, base)
    commit(project, {"docs/a.md": "x\n"})
    plan, changes = run(project, tmp_path, base=base, ref="release")
    assert changes == {"backend": True, "docs": True} and off(plan) == {}


def test_a_project_without_a_filter_file_runs_everything(project, tmp_path):
    files = {k: v for k, v in BASE.items() if k != ".github/changes.yml"}
    plan, changes = pr(project, tmp_path, files, {"docs/a.md": "x\n"})
    assert changes == {} and off(plan) == {}


def test_a_filter_file_without_the_name_keeps_the_gates(project, tmp_path):
    files = {**BASE, ".github/changes.yml": "docs:\n  patterns: ['^docs/']\n"}
    plan, _ = pr(project, tmp_path, files, {"docs/a.md": "x\n"})
    assert off(plan) == {}


def test_a_pull_request_cannot_narrow_its_own_filter(project, tmp_path):
    narrowed = "backend:\n  patterns: ['^none/']\n"
    plan, _ = pr(project, tmp_path, BASE, {".github/changes.yml": narrowed, "src/a.py": "2\n"})
    assert off(plan) == {}


@pytest.mark.parametrize(
    ("base", "head", "gone"),
    [(False, False, True), (True, False, False), (False, True, False)],
)
def test_no_database_needs_no_alembic_on_both_sides(project, tmp_path, base, head, gone):
    files = {k: v for k, v in BASE.items() if base or k != "alembic.ini"}
    change = {"src/a.py": "2\n"}
    if base != head:
        change["alembic.ini"] = "[alembic]\n" if head else None
    plan, _ = pr(project, tmp_path, files, change)
    assert (off(plan).get("migration-lint") == "no-database") is gone


def test_a_pull_request_cannot_lower_its_profile(project, tmp_path):
    files = {**BASE, "project.yaml": "profile: production\n"}
    plan, _ = pr(project, tmp_path, files, {"project.yaml": "profile: lite\n"})
    assert plan["profile"] == "production"
    assert plan["gates"]["kind"]["mode"] == "required"


def test_an_override_in_the_pull_request_does_not_relax_yet(project, tmp_path):
    from datetime import UTC, datetime, timedelta

    day = (datetime.now(UTC) + timedelta(days=30)).date().isoformat()
    head = {".github/gate-overrides.yaml": OVERRIDE.format(day=day), "src/a.py": "2\n"}
    plan, _ = pr(project, tmp_path, BASE, head)
    assert plan["gates"]["api-compatibility"]["mode"] == "required"
    assert [o["from"] for o in plan["overrides"]] == ["pull_request"]


@pytest.mark.parametrize("text", ["", "[\n"])
def test_a_broken_base_project_file_counts_as_production(project, tmp_path, text):
    plan, _ = pr(project, tmp_path, {**BASE, "project.yaml": text}, {"project.yaml": "name: x\n"})
    assert plan["profile"] == "production"


def test_a_base_project_link_counts_as_production(project, tmp_path):
    commit(project, BASE)
    (project / "project.yaml").unlink()
    # Git holds a link's target as its content: this one reads as a valid, weaker project file.
    (project / "project.yaml").symlink_to("{profile: lite}")
    base = commit(project, {})
    (project / "project.yaml").unlink()
    commit(project, {"project.yaml": "name: x\n"})
    plan, _ = run(project, tmp_path, base=base)
    assert plan["profile"] == "production"


@pytest.mark.parametrize("name", ["project.yaml", ".github/gate-overrides.yaml"])
def test_a_head_file_that_is_a_link_is_refused(project, tmp_path, name):
    base = commit(project, BASE)
    (tmp_path / "outside").write_text("[]\n" if "overrides" in name else "name: x\n")
    (project / name).unlink(missing_ok=True)
    (project / name).symlink_to(tmp_path / "outside")
    commit(project, {})
    done = run(project, tmp_path, base=base, code=2)
    assert name in done.stderr


@pytest.mark.parametrize("event", ["pull_request_target", "merge_group", "", "release"])
def test_another_event_is_refused(project, tmp_path, event):
    base = commit(project, BASE)
    run(project, tmp_path, event=event, base=base, code=2)


@pytest.mark.parametrize("base", ["", "main", "HEAD", "-x", "0" * 40])
def test_a_base_that_is_no_commit_is_refused(project, tmp_path, base):
    commit(project, BASE)
    run(project, tmp_path, base=base, code=2)


def test_a_missing_base_commit_is_fetched_by_sha(project, tmp_path):
    base = commit(project, BASE)
    commit(project, {"docs/a.md": "x\n"})
    git(project, "config", "uploadpack.allowAnySHA1InWant", "true")
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "--depth=1", f"file://{project}", str(clone)], check=True)
    plan, _ = run(clone, tmp_path, base=base)
    assert off(plan)["lint"] == "paths-unchanged"


@pytest.mark.parametrize("weak", ["profile: lite\n", None])
def test_a_pull_request_to_another_branch_meets_the_default_branchs_bar(project, tmp_path, weak):
    origin_main(project, commit(project, {**BASE, "project.yaml": "profile: production\n"}))
    base = commit(project, {"project.yaml": weak})
    commit(project, {"project.yaml": "profile: lite\n", "src/a.py": "2\n"})
    plan, _ = run(project, tmp_path, base=base, ref="release")
    assert plan["profile"] == "production"
    assert plan["gates"]["kind"]["mode"] == "required"
    assert "from the default branch" in plan["gates"]["kind"]["reason"]


def test_a_pull_request_to_a_stricter_branch_meets_that_bar_too(project, tmp_path):
    origin_main(project, commit(project, {**BASE, "project.yaml": "profile: lite\n"}))
    base = commit(project, {"project.yaml": "profile: production\n"})
    commit(project, {"project.yaml": "profile: lite\n"})
    plan, _ = run(project, tmp_path, base=base, ref="release")
    assert plan["profile"] == "production" and plan["gates"]["kind"]["mode"] == "required"


def test_without_the_default_branch_another_base_is_refused(project, tmp_path):
    base = commit(project, BASE)
    run(project, tmp_path, base=base, ref="release", code=2)


@pytest.mark.parametrize("merged", ["true", "", "null"])
def test_only_an_unmerged_pull_request_is_planned(project, tmp_path, merged):
    base = commit(project, BASE)
    assert "merged" in run(project, tmp_path, base=base, merged=merged, code=2).stderr


@pytest.mark.parametrize("event", ["push", "workflow_dispatch"])
@pytest.mark.parametrize("at", ["refs/heads/feature", "refs/pull/1/merge", "main", "refs/heads/"])
def test_a_run_for_main_on_another_ref_is_refused(project, tmp_path, event, at):
    origin_main(project, commit(project, BASE))
    run(project, tmp_path, event=event, at=at, code=2)


def test_a_tag_is_planned_only_when_its_commit_is_on_the_default_branch(project, tmp_path):
    origin_main(project, commit(project, BASE))
    plan, _ = run(project, tmp_path, event="push", at="refs/tags/v1.0.0")
    assert plan["context"] == "main"
    commit(project, {"project.yaml": "profile: lite\n"})
    run(project, tmp_path, event="workflow_dispatch", at="refs/tags/x", code=2)


def test_a_base_file_that_is_no_text_counts_as_broken(project, tmp_path):
    commit(project, BASE)
    (project / "project.yaml").write_bytes(b"name: \xff\n")
    base = commit(project, {})
    commit(project, {"project.yaml": "name: x\n"})
    plan, _ = run(project, tmp_path, base=base)
    assert plan["profile"] == "production"


FOUR = (
    "backend:\n  patterns: ['^src/']\nfrontend:\n  patterns: ['^frontend-nextjs/']\n"
    "frontend_astro:\n  patterns: ['^frontend-astro/']\ndocs:\n  patterns: ['^docs-site/']\n"
)
ALL = {
    **BASE,
    ".github/changes.yml": FOUR,
    "frontend-nextjs/a": "1\n",
    "frontend-astro/a": "1\n",
    "docs-site/a": "1\n",
}
PARTS = ("backend", "frontend", "frontend-astro", "docs")


def reasons(plan, *gates):
    return {
        g: plan["gates"][g]["reason"] if plan["gates"][g]["mode"] == "off" else "" for g in gates
    }


HELD = ("lint", "unit-tests", "api-compatibility", "accessibility", "integration-tests", "docs")


def test_a_backend_change_leaves_the_frontends_unchanged(project, tmp_path):
    plan, _ = pr(project, tmp_path, ALL, {"src/a.py": "2\n"})
    assert plan["parts"] == dict(zip(PARTS, ("run", *["unchanged"] * 3), strict=True))
    found = reasons(plan, *HELD)
    assert found.pop("accessibility") == found.pop("docs") == "paths-unchanged"
    assert set(found.values()) == {""}
    assert "part `frontend`: `unchanged`" in (tmp_path / "summary").read_text()


def test_a_frontend_change_keeps_the_gates_the_backend_shares(project, tmp_path):
    plan, _ = pr(project, tmp_path, ALL, {"frontend-nextjs/a": "2\n"})
    assert plan["parts"]["backend"] == "unchanged" and plan["parts"]["frontend"] == "run"
    found = reasons(plan, *HELD)
    assert found["integration-tests"] == "paths-unchanged"
    assert found["lint"] == found["unit-tests"] == found["api-compatibility"] == ""
    assert found["accessibility"] == ""


def test_with_every_part_unchanged_the_held_gates_are_off(project, tmp_path):
    plan, _ = pr(project, tmp_path, ALL, {"README": "x\n"})
    assert set(reasons(plan, *HELD).values()) == {"paths-unchanged"}


def test_filters_that_name_no_frontend_keep_it_running(project, tmp_path):
    files = {**ALL, ".github/changes.yml": "backend:\n  patterns: ['^src/']\n"}
    plan, _ = pr(project, tmp_path, files, {"src/a.py": "2\n"})
    assert set(plan["parts"].values()) == {"run"}


@pytest.mark.parametrize("folder", ["frontend-nextjs", "frontend-astro", "docs-site"])
def test_a_folder_removed_in_the_pull_request_still_runs(project, tmp_path, folder):
    plan, _ = pr(project, tmp_path, ALL, {f"{folder}/a": None})
    part = {"frontend-nextjs": "frontend", "docs-site": "docs"}.get(folder, folder)
    assert plan["parts"][part] == "run"


def test_on_main_a_missing_part_is_absent_and_names_the_reason(project, tmp_path):
    commit(project, BASE)
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"] == dict(zip(PARTS, ("run", *["absent"] * 3), strict=True))
    found = reasons(plan, "accessibility", "lighthouse", "docs", "lint")
    assert found["accessibility"] == "no-frontend" and found["docs"] == "no-docs"
    assert found["lint"] == ""


def test_a_frontend_alone_has_no_backend(project, tmp_path):
    commit(project, {"project.yaml": "name: x\n", "frontend-nextjs/a": "1\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["backend"] == "absent"
    assert reasons(plan, "integration-tests")["integration-tests"] == "no-backend"
    # The frontend still holds it, and the policy has no reason for it then.
    assert reasons(plan, "api-compatibility")["api-compatibility"] == ""


def test_a_part_in_another_folder_is_found_there(project, tmp_path):
    commit(project, {**BASE, "web/ui/a": "1\n"})
    plan, _ = run(project, tmp_path, event="push", FRONTEND_DIRECTORY="web/ui")
    assert plan["parts"]["frontend"] == "run"


@pytest.mark.parametrize("value", ["nowhere", "..", "../x", "/tmp", "web/../..", "-x", "a b"])
@pytest.mark.parametrize("name", ["FRONTEND_DIRECTORY", "ASTRO_DIRECTORY", "DOCS_DIRECTORY"])
def test_a_folder_setting_cannot_switch_a_part_off(project, tmp_path, name, value):
    commit(project, ALL)
    done = run(project, tmp_path, event="push", code=2, **{name: value})
    assert name in done.stderr


def test_a_project_without_any_part_keeps_the_gates_that_have_no_reason(project, tmp_path):
    commit(project, {"project.yaml": "name: x\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert set(plan["parts"].values()) == {"absent"}
    assert set(reasons(plan, "lint", "unit-tests").values()) == {""}
