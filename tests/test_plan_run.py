"""scripts/plan_run.py: the plan of a run from the project's checkout, base and head."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "plan_run.py"
sys.path.insert(0, str(ROOT / "scripts"))
import parts  # noqa: E402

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


# The kind gate is there only with a chart.
WITH_CHART = {**BASE, "charts/app/Chart.yaml": "1\n"}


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
    printed=False,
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
    if printed:
        return done.stdout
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


@pytest.mark.parametrize("event", ["push", "schedule", "workflow_dispatch"])
def test_main_runs_everything(project, tmp_path, event):
    commit(project, BASE)
    plan, changes = run(project, tmp_path, event=event)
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
    files = {**WITH_CHART, "project.yaml": "profile: production\n"}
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
    origin_main(project, commit(project, {**WITH_CHART, "project.yaml": "profile: production\n"}))
    base = commit(project, {"project.yaml": weak})
    commit(project, {"project.yaml": "profile: lite\n", "src/a.py": "2\n"})
    plan, _ = run(project, tmp_path, base=base, ref="release")
    assert plan["profile"] == "production"
    assert plan["gates"]["kind"]["mode"] == "required"
    assert "from the default branch" in plan["gates"]["kind"]["reason"]


def test_a_pull_request_to_a_stricter_branch_meets_that_bar_too(project, tmp_path):
    origin_main(project, commit(project, {**WITH_CHART, "project.yaml": "profile: lite\n"}))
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


def test_scorecard_does_not_run_on_a_tag_and_the_plan_says_why(project, tmp_path):
    origin_main(project, commit(project, BASE))
    for event in ("push", "workflow_dispatch"):
        plan, _ = run(project, tmp_path, event=event, at="refs/tags/v1.0.0")
        assert plan["gates"]["scorecard"] == {"mode": "off", "reason": "tag"}
        assert plan["gates"]["sast"]["mode"] == "required"
        plan, _ = run(project, tmp_path, event=event)
        assert plan["gates"]["scorecard"]["mode"] != "off"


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
# The parts that ALL does not have.
NONE = dict.fromkeys(("chart", "kind", "images", "live", "shell", "policies"), "absent")


def reasons(plan, *gates):
    return {
        g: plan["gates"][g]["reason"] if plan["gates"][g]["mode"] == "off" else "" for g in gates
    }


HELD = ("lint", "unit-tests", "api-compatibility", "accessibility", "integration-tests", "docs")


def test_a_backend_change_leaves_the_frontends_unchanged(project, tmp_path):
    plan, _ = pr(project, tmp_path, ALL, {"src/a.py": "2\n"})
    assert plan["parts"] == {
        **dict(zip(PARTS, ("run", *["unchanged"] * 3), strict=True)),
        "site": "run",
        **NONE,
    }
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
    assert {s for p, s in plan["parts"].items() if p not in NONE} == {"run"}


@pytest.mark.parametrize("folder", ["frontend-nextjs", "frontend-astro", "docs-site"])
def test_a_folder_removed_in_the_pull_request_is_removed(project, tmp_path, folder):
    plan, _ = pr(project, tmp_path, ALL, {f"{folder}/a": None})
    part = {"frontend-nextjs": "frontend", "docs-site": "docs"}.get(folder, folder)
    assert plan["parts"][part] == "removed"


def test_on_main_a_missing_part_is_absent_and_names_the_reason(project, tmp_path):
    commit(project, BASE)
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"] == {
        **dict(zip(PARTS, ("run", *["absent"] * 3), strict=True)),
        "site": "absent",
        **NONE,
    }
    found = reasons(plan, "accessibility", "lighthouse", "docs", "lint")
    assert found["accessibility"] == "no-frontend" and found["docs"] == "no-docs"
    assert found["lint"] == ""


def test_a_frontend_alone_has_no_backend(project, tmp_path):
    commit(project, {"project.yaml": "name: x\n", "frontend-nextjs/a": "1\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["backend"] == "absent"
    assert reasons(plan, "integration-tests")["integration-tests"] == "no-backend"
    # Without a backend there is no schema to compare, although the frontend holds the gate too.
    assert reasons(plan, "api-compatibility")["api-compatibility"] == "no-backend"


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


@pytest.mark.parametrize("mark", ["src/a.py", "pyproject.toml", "uv.lock", "alembic.ini"])
def test_each_mark_alone_makes_a_backend(project, tmp_path, mark):
    commit(project, {"project.yaml": "name: x\n", mark: "1\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["backend"] == "run"


def caller(**settings: str) -> str:
    """The project's ci workflow, as docs/use-shared-ci.md has it."""
    text = "on: push\njobs:\n  ci:\n    uses: o/pipelines/.github/workflows/reusable-ci.yml@abc\n"
    if settings:
        text += "    with:\n" + "".join(f"      {k}: {v}\n" for k, v in settings.items())
    return text


CALLER = ".github/workflows/ci.yml"
WEB = {
    **{k: v for k, v in ALL.items() if k != "frontend-nextjs/a"},
    "web/package.json": "{}\n",
    "web/a": "1\n",
    CALLER: caller(**{"frontend-directory": "web"}),
}


@pytest.mark.parametrize(
    ("changed", "part"),
    [
        ("web/a", "frontend"),
        ("src/a.py", "backend"),
        ("alembic/env.py", "backend"),
        ("tests/t.py", "backend"),
        ("docs-site/a", "docs"),
        ("x/y.md", "docs"),
        ("lychee.toml", "docs"),
        ("Makefile", "docs"),
    ],
)
def test_unchanged_needs_git_to_see_no_change_either(project, tmp_path, changed, part):
    # Filters that name none of the real places answer false for every part.
    names = ("backend", "frontend", "frontend_astro", "docs")
    narrow = "".join(f"{n}:\n  patterns: ['^none/']\n" for n in names)
    files = {**WEB, ".github/changes.yml": narrow, "x/y.md": "1\n"}
    plan, changes = pr(project, tmp_path, files, {changed: "2\n"}, FRONTEND_DIRECTORY="web")
    assert set(changes.values()) == {False}
    assert plan["parts"][part] == "run"
    others = {"backend", "frontend", "frontend-astro", "docs"} - {part}
    assert {plan["parts"][other] for other in others} == {"unchanged"}


def test_markdown_alone_is_a_docs_part_without_a_site(project, tmp_path):
    commit(project, {**BASE, "notes.md": "x\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert (plan["parts"]["docs"], plan["parts"]["site"]) == ("run", "absent")
    assert reasons(plan, "docs")["docs"] == ""


@pytest.mark.parametrize(
    "name",
    [
        "package.json",
        "web/package.json",
        "worker/pyproject.toml",
        "a/tests/package.json",
        "src/x/pyproject.toml",
        "alembic/package.json",
        "tests/e2e/package.json",
        "frontend-nextjs/sub/package.json",
        "frontend-nextjs/pyproject.toml",
        "docs-site/x/package.json",
    ],
)
def test_a_manifest_outside_the_parts_stops_the_plan(project, tmp_path, name):
    commit(project, {**ALL, name: "{}\n"})
    done = run(project, tmp_path, event="push", code=2)
    assert name in done.stderr and "manifest_folders" in done.stderr
    assert "frontend-directory" in done.stderr


@pytest.mark.parametrize(
    "name",
    [
        "pyproject.toml",
        "frontend-nextjs/package.json",
        "frontend-astro/package.json",
        "docs-site/package.json",
    ],
)
def test_a_manifest_in_a_known_place_is_fine(project, tmp_path, name):
    commit(project, {**ALL, name: "{}\n"})
    run(project, tmp_path, event="push")


def listed(*folders: str) -> str:
    return f"name: x\nmanifest_folders: [{', '.join(folders)}]\n"


def test_a_folder_the_base_lists_may_hold_a_manifest(project, tmp_path):
    files = {**ALL, "project.yaml": listed("tools", "'.'")}
    files.update({"tools/a/package.json": "{}\n", "package.json": "{}\n"})
    pr(project, tmp_path, files, {"src/a.py": "2\n"})


def test_a_list_of_the_pull_request_alone_allows_nothing(project, tmp_path):
    head = {"project.yaml": listed("tools"), "tools/package.json": "{}\n"}
    base = commit(project, ALL)
    commit(project, head)
    assert "tools/package.json" in run(project, tmp_path, base=base, code=2).stderr


@pytest.mark.parametrize("value", ["tools", "[..]", "[1]", "[/x]"])
def test_a_list_that_cannot_be_read_is_refused(project, tmp_path, value):
    commit(project, {**ALL, "project.yaml": f"manifest_folders: {value}\n"})
    assert "manifest_folders" in run(project, tmp_path, event="push", code=2).stderr


@pytest.mark.parametrize(
    "text", ["frontends: [frontend-nextjs, web]\n", "docs_site: handbook\n", "frontends: web\n"]
)
def test_a_declared_part_that_is_nowhere_stops_the_plan(project, tmp_path, text):
    commit(project, {**ALL, "project.yaml": text})
    done = run(project, tmp_path, event="push", code=2)
    assert "web" in done.stderr or "handbook" in done.stderr or "list of folders" in done.stderr


def test_the_pull_request_that_drops_a_wrong_declaration_passes(project, tmp_path):
    files = {**ALL, "project.yaml": "frontends: [web]\n"}
    pr(project, tmp_path, files, {"project.yaml": "name: x\n"})


DECLARED = "frontends: [frontend-nextjs, frontend-astro]\ndocs_site: docs-site\n"
WHOLE = {
    **ALL,
    "project.yaml": DECLARED,
    CALLER: caller(),
    "frontend-nextjs/package.json": "{}\n",
}
GONE = {"frontend-nextjs/a": None, "frontend-nextjs/package.json": None}
UNDECLARED = {"project.yaml": "frontends: [frontend-astro]\ndocs_site: docs-site\n"}


def test_a_pull_request_that_removes_a_part_says_so_and_runs_the_others(project, tmp_path):
    plan, _ = pr(project, tmp_path, WHOLE, {**GONE, **UNDECLARED})
    assert plan["parts"]["frontend"] == "removed"
    # What is left is checked, although it did not change.
    assert plan["parts"]["backend"] == plan["parts"]["frontend-astro"] == "run"
    found = reasons(plan, "lint", "unit-tests", "accessibility")
    assert set(found.values()) == {""}
    said = "**This pull request removes the frontend; its checks no longer run.**"
    assert said in (tmp_path / "summary").read_text()


def test_a_removed_backend_takes_its_gates_with_it(project, tmp_path):
    head = {"src/a.py": None, "alembic.ini": None}
    plan, _ = pr(project, tmp_path, WHOLE, head)
    assert plan["parts"]["backend"] == "removed"
    found = reasons(plan, "integration-tests", "api-compatibility", "migration-lint")
    assert found == {
        "integration-tests": "no-backend",
        "api-compatibility": "no-backend",
        "migration-lint": "no-database",
    }


def test_a_removed_docs_site_leaves_the_checks_of_the_markdown(project, tmp_path):
    files = {**WHOLE, "notes.md": "x\n"}
    head = {"docs-site/a": None, "project.yaml": "frontends: [frontend-nextjs, frontend-astro]\n"}
    plan, _ = pr(project, tmp_path, files, head)
    assert (plan["parts"]["docs"], plan["parts"]["site"]) == ("run", "removed")
    assert "removes the docs site" in (tmp_path / "summary").read_text()


def test_a_backend_is_not_removed_while_one_mark_is_left(project, tmp_path):
    plan, _ = pr(project, tmp_path, WHOLE, {"src/a.py": None})
    assert plan["parts"]["backend"] == "run"


def test_a_folder_renamed_with_small_edits_is_not_a_removal(project, tmp_path):
    head = {**GONE, **UNDECLARED, "web/a": "2\n", "web/package.json": "{ }\n"}
    base = commit(project, WHOLE)
    commit(project, head)
    assert "web/package.json" in run(project, tmp_path, base=base, code=2).stderr


@pytest.mark.parametrize("folder", ["frontend-nextjs", "apps/web"])
def test_a_folder_replaced_by_a_link_is_not_a_removal(project, tmp_path, folder):
    files = {**WHOLE, "apps/web/a": "1\n", CALLER: caller()}
    env = {}
    if folder == "apps/web":
        files[CALLER] = caller(**{"frontend-directory": folder})
        env = {"FRONTEND_DIRECTORY": folder}
        del files["frontend-nextjs/a"], files["frontend-nextjs/package.json"]
        files["project.yaml"] = "name: x\n"
    base = commit(project, files)
    top = project / folder.split("/")[0]
    for path in sorted(top.rglob("*"), reverse=True):
        path.rmdir() if path.is_dir() else path.unlink()
    top.rmdir()
    top.symlink_to("frontend-astro")
    commit(project, UNDECLARED if folder != "apps/web" else {})
    plan, _ = run(project, tmp_path, base=base, **env)
    assert plan["parts"]["frontend"] == "run"


@pytest.mark.parametrize("before", ["web", "${{ vars.FRONTEND }}"])
def test_a_setting_changed_in_the_same_pull_request_is_not_a_removal(project, tmp_path, before):
    files = {**WEB, CALLER: caller(**{"frontend-directory": before})}
    head = {"web/a": None, "web/package.json": None, CALLER: caller()}
    plan, _ = pr(project, tmp_path, files, head)
    assert plan["parts"]["frontend"] == "run"


def test_a_part_that_the_project_file_still_declares_is_not_removed(project, tmp_path):
    plan, _ = pr(project, tmp_path, WHOLE, GONE)
    assert plan["parts"]["frontend"] == "run"


def test_the_only_part_cannot_be_removed(project, tmp_path):
    files = {"project.yaml": "name: x\n", "frontend-nextjs/a": "1\n", "keep": "1\n"}
    plan, _ = pr(project, tmp_path, files, {"frontend-nextjs/a": None})
    assert plan["parts"]["frontend"] == "run"


MOVED = {"tests/web/a": "1\n", "tests/web/package.json": "{}\n"}


def test_a_part_moved_below_tests_is_not_removed(project, tmp_path):
    base = commit(project, WHOLE)
    commit(project, {**GONE, **UNDECLARED, **MOVED})
    assert "tests/web/package.json" in run(project, tmp_path, base=base, code=2).stderr


def test_the_first_step_of_a_move_in_two_is_refused(project, tmp_path):
    base = commit(project, WHOLE)
    commit(project, MOVED)
    assert "tests/web/package.json" in run(project, tmp_path, base=base, code=2).stderr


def submodule(repo: Path, path: str) -> None:
    """A submodule that is not checked out: its commit in the index and an empty folder."""
    (repo / path).mkdir(parents=True)
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},{path}")


@pytest.mark.parametrize("path", ["vendor", "tests/vendor", "frontend-nextjs/lib"])
@pytest.mark.parametrize("folders", ["", "'.'", "other"])
def test_a_submodule_stops_the_plan(project, tmp_path, path, folders):
    commit(project, {**ALL, "project.yaml": listed(folders)})
    submodule(project, path)
    commit(project, {})
    done = run(project, tmp_path, event="push", code=2)
    assert path in done.stderr and "submodule" in done.stderr


@pytest.mark.parametrize("folder", ["vendor", "vendor/lib"])
def test_a_submodule_that_the_base_lists_is_accepted(project, tmp_path, folder):
    commit(project, {**ALL, "project.yaml": listed(folder)})
    submodule(project, "vendor/lib")
    base = commit(project, {})
    commit(project, {"src/a.py": "2\n"})
    run(project, tmp_path, base=base)


def test_a_file_name_that_is_no_text_does_not_stop_the_plan(project, tmp_path):
    with open(os.fsencode(project) + b"/\xff", "wb"):
        pass
    commit(project, ALL)
    run(project, tmp_path, event="push")


@pytest.mark.parametrize("folder", ["é", 'a"b', "a\tb"])
def test_a_manifest_in_a_folder_with_an_unusual_name_is_found(project, tmp_path, folder):
    commit(project, {**ALL, f"{folder}/package.json": "{}\n"})
    assert "manifest" in run(project, tmp_path, event="push", code=2).stderr


BACKEND_ONLY = {**BASE, ".github/changes.yml": FOUR, "openapi.json": "1\n"}


def test_a_backend_alone_keeps_api_compatibility(project, tmp_path):
    plan, _ = pr(project, tmp_path, BACKEND_ONLY, {"src/a.py": "2\n"})
    assert reasons(plan, "api-compatibility") == {"api-compatibility": ""}


def test_the_base_s_openapi_file_is_the_one_of_the_base_s_caller(project, tmp_path):
    files = {**BACKEND_ONLY, CALLER: caller(**{"openapi-file": "openapi.json"})}
    head = {CALLER: caller(**{"openapi-file": "new.json"})}
    plan, _ = pr(project, tmp_path, {**files, "new.json": "1\n"}, head, OPENAPI_FILE="new.json")
    assert plan["openapi_base"] == "openapi.json" and plan["parts"]["backend"] == "run"


def test_without_a_caller_in_the_base_its_openapi_file_is_the_head_s(project, tmp_path):
    plan, _ = pr(project, tmp_path, BACKEND_ONLY, {}, OPENAPI_FILE="openapi.json")
    assert plan["openapi_base"] == "openapi.json"


def test_a_base_caller_that_passes_nothing_used_the_default(project, tmp_path):
    files = {**BACKEND_ONLY, CALLER: caller()}
    head = {CALLER: caller(**{"openapi-file": "openapi.json"})}
    plan, _ = pr(project, tmp_path, files, head, OPENAPI_FILE="openapi.json")
    assert plan["openapi_base"] == "frontend-nextjs/lib/api/openapi.json"


@pytest.mark.parametrize("value", ["..", "/tmp/x", "a b", "${{ vars.X }}"])
def test_an_openapi_file_that_is_no_path_of_the_project_is_refused(project, tmp_path, value):
    commit(project, ALL)
    done = run(project, tmp_path, event="push", code=2, OPENAPI_FILE=value)
    assert "OPENAPI_FILE" in done.stderr


def test_a_change_of_the_openapi_file_alone_runs_the_backend(project, tmp_path):
    names = ("backend", "frontend", "frontend_astro", "docs")
    narrow = "".join(f"{n}:\n  patterns: ['^none/']\n" for n in names)
    files = {**ALL, ".github/changes.yml": narrow, "openapi.json": "1\n"}
    plan, _ = pr(project, tmp_path, files, {"openapi.json": "2\n"}, OPENAPI_FILE="openapi.json")
    assert plan["parts"]["backend"] == "run"


def test_the_last_frontend_beside_a_backend_can_be_removed(project, tmp_path):
    files = {**BASE, "frontend-nextjs/a": "1\n"}
    plan, _ = pr(project, tmp_path, files, {"frontend-nextjs/a": None})
    assert plan["parts"]["frontend"] == "removed"
    assert reasons(plan, "api-compatibility") == {"api-compatibility": ""}


CHARTED = {**ALL, "charts/app/Chart.yaml": "1\n", "charts/app/values.yaml": "1\n"}


def test_a_chart_is_a_part(project, tmp_path):
    commit(project, CHARTED)
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["chart"] == "run" and reasons(plan, "chart") == {"chart": ""}


def test_without_a_chart_the_gate_is_off(project, tmp_path):
    commit(project, ALL)
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["chart"] == "absent" and reasons(plan, "chart") == {"chart": "no-chart"}


def test_without_a_name_in_the_filter_file_the_chart_is_checked(project, tmp_path):
    plan, _ = pr(project, tmp_path, CHARTED, {"README": "x\n"})
    assert plan["parts"]["chart"] == "run"


@pytest.mark.parametrize(
    ("changed", "state"),
    [
        ("README", "unchanged"),
        ("charts/app/values.yaml", "run"),
        ("project.yaml.bak", "unchanged"),
        ("Makefile", "run"),
        ("scripts/x.sh", "run"),
        ("deploy/cloudflared/a.yaml", "run"),
        ("infra/k8s/bootstrap/values.yaml", "run"),
    ],
)
def test_an_unchanged_chart_needs_filter_and_git(project, tmp_path, changed, state):
    files = {**CHARTED, ".github/changes.yml": FOUR + "chart:\n  patterns: ['^none/']\n"}
    plan, _ = pr(project, tmp_path, files, {changed: "2\n"})
    assert plan["parts"]["chart"] == state


def test_a_removed_chart_is_removed(project, tmp_path):
    gone = {"charts/app/Chart.yaml": None, "charts/app/values.yaml": None}
    plan, _ = pr(project, tmp_path, CHARTED, gone)
    assert plan["parts"]["chart"] == "removed"
    assert "removes the chart" in (tmp_path / "summary").read_text()


def test_a_chart_in_another_folder_is_named_by_the_setting(project, tmp_path):
    commit(project, {**BASE, "deploy/chart/Chart.yaml": "1\n"})
    plan, _ = run(project, tmp_path, event="push", CHART_DIRECTORY="deploy/chart")
    assert plan["parts"]["chart"] == "run"


def test_a_changed_chart_setting_runs_the_chart(project, tmp_path):
    files = {**CHARTED, ".github/changes.yml": FOUR + "chart:\n  patterns: ['^none/']\n"}
    files[CALLER] = caller(**{"chart-directory": "other"})
    files["other/Chart.yaml"] = "1\n"
    files["project.yaml"] = "name: x\nmanifest_folders: [other]\n"
    plan, _ = pr(project, tmp_path, files, {CALLER: caller()})
    assert plan["parts"]["chart"] == "run"


@pytest.mark.parametrize("name", ["deploy/x/Chart.yaml", "Chart.yaml"])
def test_a_chart_outside_the_chart_folder_stops_the_plan(project, tmp_path, name):
    commit(project, {**CHARTED, name: "1\n"})
    done = run(project, tmp_path, event="push", code=2)
    assert name in done.stderr and "chart-directory" in done.stderr


def test_a_subchart_and_a_listed_chart_are_fine(project, tmp_path):
    files = {**CHARTED, "charts/app/charts/sub/Chart.yaml": "1\n", "b/Chart.yaml": "1\n"}
    files["project.yaml"] = "name: x\nmanifest_folders: [b]\n"
    commit(project, files)
    run(project, tmp_path, event="push")


MANIFEST = ".github/container-images.yml"
IMAGED = {
    **ALL,
    "Dockerfile.backend": "FROM x\n",
    MANIFEST: "images:\n  - id: a\n    context: svc\n",
}
NARROW_IMAGES = FOUR + "images:\n  patterns: ['^none/']\n"


@pytest.mark.parametrize("name", ["Dockerfile", "a/b.Dockerfile", "Containerfile.x", MANIFEST])
def test_a_dockerfile_or_the_manifest_alone_makes_images(project, tmp_path, name):
    commit(project, {**ALL, name: "images: []\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["images"] == "run" and reasons(plan, "container-hardening") == {
        "container-hardening": ""
    }


@pytest.mark.parametrize("name", ["Dockerfile-notes.md", "docs/Dockerfile.txt"])
def test_a_document_named_like_a_dockerfile_is_none(project, tmp_path, name):
    commit(project, {**ALL, name: "x\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["images"] == "absent"
    assert reasons(plan, "container-hardening") == {"container-hardening": "no-images"}


@pytest.mark.parametrize(
    ("changed", "state"),
    [
        ("README", "unchanged"),
        ("charts/app/values.yaml", "unchanged"),
        ("Dockerfile.backend", "run"),
        ("new.Dockerfile", "run"),
        (MANIFEST, "run"),
        ("src/a.py", "run"),
        ("frontend-nextjs/a", "run"),
        (".dockerignore", "run"),
        ("svc/main.go", "run"),
    ],
)
def test_unchanged_images_need_filter_and_git(project, tmp_path, changed, state):
    files = {**IMAGED, ".github/changes.yml": NARROW_IMAGES, "svc/x": "1\n"}
    head = {changed: "images:\n  - id: a\n    context: svc\n# 2\n"}
    plan, _ = pr(project, tmp_path, files, head)
    assert plan["parts"]["images"] == state


def test_removed_images_are_removed(project, tmp_path):
    plan, _ = pr(project, tmp_path, IMAGED, {"Dockerfile.backend": None, MANIFEST: None})
    assert plan["parts"]["images"] == "removed"


def test_the_manifest_alone_removed_is_not_a_removal(project, tmp_path):
    plan, _ = pr(project, tmp_path, IMAGED, {MANIFEST: None})
    assert plan["parts"]["images"] == "run"


@pytest.mark.parametrize(
    "text", ["name: x\ndockerfiles: [Dockerfile.gone]\n", "name: x\ndockerfiles: x\n"]
)
def test_a_declared_dockerfile_that_is_nowhere_stops_the_plan(project, tmp_path, text):
    commit(project, {**IMAGED, "project.yaml": text})
    done = run(project, tmp_path, event="push", code=2)
    assert "project.yaml" in done.stderr


def test_a_dockerfile_still_declared_is_not_removed(project, tmp_path):
    files = {**IMAGED, "project.yaml": "name: x\ndockerfiles: [Dockerfile.backend]\n"}
    plan, _ = pr(project, tmp_path, files, {"Dockerfile.backend": None, MANIFEST: None})
    assert plan["parts"]["images"] == "run"


SHELLED = {**ALL, "scripts/a.sh": "1\n", "tests/scripts/a.bats": "1\n"}
POLICIED = {
    **SHELLED,
    "deploy/policies/p.yaml": "1\n",
    "deploy/policies/t/kyverno-test.yaml": "1\n",
}
NARROW_SHELL = FOUR + "shell:\n  patterns: ['^none/']\npolicies:\n  patterns: ['^none/']\n"
GATE = "shell-policy-tests"


@pytest.mark.parametrize("name", ["a.sh", "tests/scripts/a.bats"])
def test_a_shell_file_alone_makes_the_shell_part(project, tmp_path, name):
    commit(project, {**ALL, name: "1\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert (plan["parts"]["shell"], plan["parts"]["policies"]) == ("run", "absent")
    assert reasons(plan, GATE) == {GATE: ""}


def test_without_shell_and_policies_no_reason_switches_the_gate_off(project, tmp_path):
    commit(project, ALL)
    plan, _ = run(project, tmp_path, event="push")
    assert reasons(plan, GATE) == {GATE: ""}


@pytest.mark.parametrize("changed", ["README", "x/y.sh", "deploy/policies/p.yaml"])
def test_the_shell_gate_is_never_narrowed_by_changed_files(project, tmp_path, changed):
    files = {**POLICIED, ".github/changes.yml": NARROW_SHELL}
    plan, _ = pr(project, tmp_path, files, {changed: "2\n"})
    assert (plan["parts"]["shell"], plan["parts"]["policies"]) == ("run", "run")
    assert reasons(plan, GATE) == {GATE: ""}


def test_a_pull_request_that_removes_the_policies_says_so(project, tmp_path):
    gone = {"deploy/policies/p.yaml": None, "deploy/policies/t/kyverno-test.yaml": None}
    plan, _ = pr(project, tmp_path, POLICIED, gone)
    assert plan["parts"]["policies"] == "removed" and plan["parts"]["shell"] == "run"
    assert "removes the policy tests" in (tmp_path / "summary").read_text()


@pytest.mark.parametrize(
    ("name", "setting"),
    [
        ("other/a.bats", "bats-directories"),
        ("tests/scripts/sub/a.bats", "bats-directories"),
        ("deploy/x/kyverno-test.yaml", "policy-directory"),
    ],
)
def test_a_test_where_no_job_runs_it_stops_the_plan(project, tmp_path, name, setting):
    commit(project, {**POLICIED, name: "1\n"})
    done = run(project, tmp_path, event="push", code=2)
    assert name in done.stderr and setting in done.stderr


def test_the_settings_name_the_test_folders(project, tmp_path):
    files = {**ALL, "t/a.bats": "1\n", "pol/kyverno-test.yaml": "1\n"}
    commit(project, files)
    plan, _ = run(project, tmp_path, event="push", BATS_DIRECTORIES="t", POLICY_DIRECTORY="pol")
    assert (plan["parts"]["shell"], plan["parts"]["policies"]) == ("run", "run")


@pytest.mark.parametrize("value", ["..", "a  b", "t ../x"])
def test_a_bats_folder_outside_the_project_is_refused(project, tmp_path, value):
    commit(project, ALL)
    done = run(project, tmp_path, event="push", code=2, BATS_DIRECTORIES=value)
    assert "BATS_DIRECTORIES" in done.stderr


def test_a_chart_setting_that_differs_from_the_base_s_runs_the_chart(project, tmp_path):
    """git sees no change of the chart's paths here: only the setting says so."""
    files = {**CHARTED, ".github/changes.yml": FOUR + "chart:\n  patterns: ['^none/']\n"}
    files[CALLER] = caller()
    files["other/Chart.yaml"] = "1\n"
    files["project.yaml"] = "name: x\nmanifest_folders: [charts/app, other]\n"
    plan, _ = pr(project, tmp_path, files, {"README": "x\n"}, CHART_DIRECTORY="other")
    assert plan["parts"]["chart"] == "run"


BACKEND_LOOK = ("src", "pyproject.toml", "uv.lock", "alembic.ini", "alembic", "tests")
# Written out: a row taken from the table would go when the table's entry goes.
ALSO = {
    "chart": (
        "project.yaml",
        "Makefile",
        "scripts",
        "deploy",
        "infra",
        ".github",
        "tools",
        "mise.toml",
        "mise.lock",
    ),
    "images": (
        *BACKEND_LOOK,
        "README.md",
        "LICENSE",
        "VERSION",
        ".dockerignore",
        ".hadolint.yaml",
        ".hadolint.yml",
        ".github",
        "scripts",
        "tools",
        "mise.toml",
        "mise.lock",
    ),
}
FOLDERS_OF_ALSO = ("src", "alembic", "tests", "scripts", "deploy", "infra", ".github", "tools")


# The cluster tests and the live suite read what the images are built from, and more.
RUN_LOOK = (*ALSO["images"], "project.yaml", "Makefile", "deploy", "infra")
ALSO["kind"] = ALSO["live"] = RUN_LOOK


def test_the_table_of_what_unchanged_also_needs():
    assert parts.ALSO_UNCHANGED == ALSO


@pytest.mark.parametrize(("part", "name"), [(p, n) for p, names in ALSO.items() for n in names])
def test_each_of_these_paths_runs_its_part(project, tmp_path, part, name):
    narrow = FOUR + f"{part}:\n  patterns: ['^none/']\n"
    files = {
        **(CHARTED if part == "chart" else {**IMAGED, **CHARTED}),
        ".github/changes.yml": narrow,
    }
    changed = f"{name}/zz" if name in FOLDERS_OF_ALSO else name
    text = "name: y\n" if name == "project.yaml" else "2\n"
    plan, _ = pr(project, tmp_path, files, {changed: text})
    assert plan["parts"][part] == "run"


@pytest.mark.parametrize("manifest", ["images: [\n", "images: 1\n", "- a\n"])
def test_an_unreadable_manifest_leaves_no_image_unchanged(project, tmp_path, manifest):
    files = {**IMAGED, MANIFEST: manifest, ".github/changes.yml": NARROW_IMAGES}
    plan, _ = pr(project, tmp_path, files, {"README": "x\n"})
    assert plan["parts"]["images"] == "run"


RUN_PARTS = FOUR + "chart:\n  patterns: ['^charts/']\nkind:\n  patterns: ['^charts/']\n"
RUN_PARTS += "live:\n  patterns: ['^nothing/']\n"
CLUSTERED = {**CHARTED, **IMAGED, ".github/changes.yml": RUN_PARTS}


def test_the_cluster_tests_and_the_live_suite_are_parts(project, tmp_path):
    commit(project, CLUSTERED)
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["kind"] == plan["parts"]["live"] == "run"


def test_without_a_chart_or_images_they_do_not_apply(project, tmp_path):
    commit(project, ALL)
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["kind"] == plan["parts"]["live"] == "absent"
    assert reasons(plan, "kind", "live-suite") == {"kind": "no-chart", "live-suite": "no-images"}


@pytest.mark.parametrize(
    ("changed", "kind", "live"),
    [
        ("notes.txt", "unchanged", "unchanged"),
        # What the images are built from reaches the cluster, whatever the filter says of the chart.
        ("src/a.py", "run", "run"),
        ("frontend-nextjs/a", "run", "run"),
        ("svc/x", "run", "run"),
        ("charts/app/values.yaml", "run", "unchanged"),
    ],
)
def test_they_are_unchanged_only_when_git_shows_nothing_they_read(
    project, tmp_path, changed, kind, live
):
    plan, _ = pr(project, tmp_path, CLUSTERED, {changed: "2\n"})
    assert (plan["parts"]["kind"], plan["parts"]["live"]) == (kind, live)
    off = "paths-unchanged" if kind == "unchanged" else ""
    assert reasons(plan, "kind") == {"kind": off}


def test_zap_goes_with_the_cluster_and_with_a_backend(project, tmp_path):
    plan, _ = pr(project, tmp_path, CLUSTERED, {"notes.txt": "2\n"})
    assert reasons(plan, "dast") == {"dast": "paths-unchanged"}
    plan, _ = run(project, tmp_path, event="push")
    assert reasons(plan, "dast") == {"dast": ""}
    commit(project, {name: None for name in CLUSTERED if name.startswith("charts/app/")})
    plan, _ = run(project, tmp_path, event="push")
    assert reasons(plan, "dast") == {"dast": "no-chart"}


def test_without_a_backend_zap_has_nothing_to_scan(project, tmp_path):
    files = {
        "project.yaml": "name: x\n",
        "frontend-nextjs/a": "1\n",
        "charts/app/Chart.yaml": "1\n",
    }
    commit(project, files)
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["kind"] == "run"
    assert reasons(plan, "kind", "dast") == {"kind": "", "dast": "no-backend"}


def test_a_filter_without_their_names_keeps_them_running(project, tmp_path):
    files = {**CLUSTERED, ".github/changes.yml": FOUR}
    plan, _ = pr(project, tmp_path, files, {"notes.txt": "2\n"})
    assert plan["parts"]["kind"] == plan["parts"]["live"] == "run"


def test_another_chart_setting_runs_the_cluster_tests(project, tmp_path):
    files = {**CLUSTERED, "other/Chart.yaml": "1\n", "project.yaml": "name: y\n"}
    files["project.yaml"] = "name: y\nmanifest_folders: [charts]\n"
    plan, _ = pr(project, tmp_path, files, {"notes.txt": "2\n"}, CHART_DIRECTORY="other")
    assert plan["parts"]["kind"] == "run"


def test_a_removed_chart_takes_the_cluster_tests_with_it(project, tmp_path):
    gone = {"charts/app/Chart.yaml": None, "charts/app/values.yaml": None}
    plan, _ = pr(project, tmp_path, CLUSTERED, gone)
    assert plan["parts"]["kind"] == "removed"
    assert reasons(plan, "kind") == {"kind": "no-chart"}


def test_the_project_file_may_list_the_suites(project, tmp_path):
    files = {**BASE, "project.yaml": "name: x\nkind_suites: []\nlive_suites: []\n"}
    commit(project, files)
    run(project, tmp_path, event="push")


# A project that lists suites wants them run: a missing part must not switch the gate off.
LISTED = {"kind": "kind_suites", "live": "live_suites"}
GATE_OF = {"kind": "kind", "live": "live-suite"}
SOME = "[{node: floor, targets: [a]}]"
NO_IMAGE = {"Dockerfile.backend": None, MANIFEST: None}
NO_CHART = {"charts/app/Chart.yaml": None, "charts/app/values.yaml": None}


@pytest.mark.parametrize("part", list(LISTED))
@pytest.mark.parametrize("value", [SOME, "3", "nonsense", "{}", ""])
def test_a_list_without_its_part_keeps_the_gate_on(project, tmp_path, part, value):
    commit(project, {**ALL, "project.yaml": f"name: x\n{LISTED[part]}: {value}\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"][part] == "run"
    assert reasons(plan, GATE_OF[part]) == {GATE_OF[part]: ""}


@pytest.mark.parametrize("part", list(LISTED))
def test_an_empty_list_without_its_part_switches_the_gate_off(project, tmp_path, part):
    commit(project, {**ALL, "project.yaml": f"name: x\n{LISTED[part]}: []\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"][part] == "absent"


@pytest.mark.parametrize("part", list(LISTED))
@pytest.mark.parametrize("left", ["", "KEY: []\n"])
def test_a_removed_list_without_its_part_is_named(project, tmp_path, part, left):
    files = {**ALL, "project.yaml": f"name: x\n{LISTED[part]}: {SOME}\n"}
    head = {"project.yaml": "name: x\n" + left.replace("KEY", LISTED[part])}
    plan, _ = pr(project, tmp_path, files, head)
    assert plan["parts"][part] == "removed"
    line = f"This pull request removes the {parts.NAMES[part]}"
    assert line in (tmp_path / "summary").read_text()


def test_a_broken_project_file_on_the_base_does_not_stop_the_plan(project, tmp_path):
    files = {**ALL, "project.yaml": "a: [\n"}
    plan, _ = pr(project, tmp_path, files, {"project.yaml": "name: x\n"})
    assert plan["parts"]["live"] == plan["parts"]["kind"] == "absent"


def test_a_removed_part_is_a_warning_on_the_pull_request(project, tmp_path):
    base = commit(project, IMAGED)
    commit(project, NO_IMAGE)
    said = run(project, tmp_path, base=base, printed=True)
    assert "::warning title=Checks removed::no more checks for: images" in said


@pytest.mark.parametrize(("part", "gone"), [("kind", NO_CHART), ("live", NO_IMAGE)])
def test_a_list_keeps_the_gate_of_a_removed_part_on(project, tmp_path, part, gone):
    files = {**CLUSTERED, "project.yaml": f"name: x\n{LISTED[part]}: {SOME}\n"}
    plan, _ = pr(project, tmp_path, files, gone)
    assert plan["parts"][part] == "run"
    assert reasons(plan, GATE_OF[part]) == {GATE_OF[part]: ""}
    other = "chart" if part == "kind" else "images"
    assert plan["parts"][other] == "removed"


# iac-scan is off only in a project that has nothing for Checkov, on either side.

POD = "apiVersion: v1\nkind: Pod\n"
NOTHING = {"project.yaml": "name: x\n", "src/a.py": "1\n", "a.yaml": "a: 1\n"}


@pytest.mark.parametrize(
    "name", ["charts/app/Chart.yaml", "infra/main.tf", "x.tf.json", "x.tofu", "t.template"]
)
def test_a_file_checkov_could_read_keeps_the_iac_scan(project, tmp_path, name):
    plan, _ = pr(project, tmp_path, NOTHING, {name: "x\n"})
    assert reasons(plan, "iac-scan") == {"iac-scan": ""}


@pytest.mark.parametrize(
    "name", ["Dockerfile", "docker/api.Dockerfile", "compose.yaml", "docker-compose.dev.yml"]
)
def test_what_checkov_never_reads_does_not_switch_the_scan_on(project, tmp_path, name):
    plan, _ = pr(project, tmp_path, NOTHING, {name: "x\n"})
    assert reasons(plan, "iac-scan") == {"iac-scan": "no-iac"}


@pytest.mark.parametrize("name", ["p.yaml", "d/p.yml", "p.json"])
def test_a_utf_16_file_counts_as_infrastructure(project, tmp_path, name):
    commit(project, NOTHING)
    (project / name).parent.mkdir(exist_ok=True)
    (project / name).write_bytes(POD.encode("utf-16"))
    (project / ".gitattributes").write_text("* diff\n")
    commit(project, {})
    plan, _ = run(project, tmp_path, event="push")
    assert reasons(plan, "iac-scan") == {"iac-scan": ""}


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("deploy/p.yaml", POD),
        ("p.json", '{"apiVersion": "v1", "kind": "Pod"}'),
        ("p.yml", '"api\\u0056ersion": v1\n'),
        ("t.yaml", "AWSTemplateFormatVersion: 1\n"),
        ("t.template", "Resources: {b: {Type: 'AWS::S3::Bucket'}}\n"),
    ],
)
def test_a_manifest_or_a_template_keeps_the_iac_scan(project, tmp_path, name, text):
    plan, _ = pr(project, tmp_path, NOTHING, {name: text})
    assert reasons(plan, "iac-scan") == {"iac-scan": ""}


def test_without_infrastructure_code_the_iac_scan_is_off(project, tmp_path):
    plan, _ = pr(project, tmp_path, NOTHING, {"src/a.py": "2\n"})
    assert reasons(plan, "iac-scan") == {"iac-scan": "no-iac"}
    plan, _ = run(project, tmp_path, event="push")
    assert reasons(plan, "iac-scan") == {"iac-scan": "no-iac"}


def test_only_head_decides_and_infrastructure_that_goes_is_named(project, tmp_path, capsys):
    base = commit(project, {**NOTHING, "p.yaml": POD})
    commit(project, {"p.yaml": None})
    said = run(project, tmp_path, base=base, printed=True)
    assert said.count("::warning title=Checks removed::no more checks for: infrastructure") == 1
    plan, _ = run(project, tmp_path, base=base)
    assert reasons(plan, "iac-scan") == {"iac-scan": "no-iac"}
    assert "removes the infrastructure code" in (tmp_path / "summary").read_text()


RELEASE = "lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml@v1.0.0"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"jobs:\n  r:\n    uses: {RELEASE}\n", True),
        (f"jobs:\n  r:\n    uses: Lodestar-Platform/{RELEASE.split('/', 1)[1]}\n", True),
        (f"jobs:\n  r:\n    runs-on: x\n    steps: []\n# uses: {RELEASE}\n", False),
        (f"jobs:\n  r:\n    steps:\n      - run: echo {RELEASE}\n", False),
        (f"jobs:\n  r:\n    uses: someone/{RELEASE.split('/', 1)[1]}\n", False),
        ("jobs: [\n", False),
    ],
)
def test_the_plan_says_whether_a_job_calls_the_release(project, tmp_path, text, expected):
    commit(project, {**BASE, ".github/workflows/release.yml": text})
    plan, _ = run(project, tmp_path, event="push", at="refs/heads/main")
    assert plan["release-caller"] is expected


@pytest.mark.parametrize("name", parts.USUAL_DOCS)
def test_the_usual_files_at_the_top_alone_are_no_documentation(project, tmp_path, name):
    commit(project, {**BASE, name: "x\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["docs"] == "absent"


@pytest.mark.parametrize(
    "name", ["docs/a.txt", "src/README.md", "USAGE.md", "a.mdx", "a.markdown", "a.rst", "x/a.adoc"]
)
def test_a_docs_folder_or_other_markdown_is_documentation(project, tmp_path, name):
    commit(project, {**BASE, name: "x\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["docs"] == "run"


def test_a_declared_chart_without_its_folder_runs(project, tmp_path):
    commit(project, {**BASE, "project.yaml": "name: x\nchart:\n  rules: true\n"})
    plan, _ = run(project, tmp_path, event="push")
    assert plan["parts"]["chart"] == "run"


@pytest.mark.parametrize("key", parts.CHART_PATHS)
def test_a_change_at_a_declared_path_runs_the_chart(project, tmp_path, key):
    files = {
        **WITH_CHART,
        ".github/changes.yml": FILTERS + "chart:\n  patterns: ['^charts/']\n",
        "project.yaml": f"name: x\nchart:\n  {key}: ops/own\n",
        "ops/own/a": "1\n",
    }
    base = commit(project, files)
    commit(project, {"ops/own/a": "2\n"})
    plan, _ = run(project, tmp_path, base=base)
    assert plan["parts"]["chart"] == "run"
    # The base's path counts when the pull request drops the line.
    commit(project, {"project.yaml": "name: x\n"})
    plan, _ = run(project, tmp_path, base=base)
    assert plan["parts"]["chart"] == "run"


def test_a_change_elsewhere_leaves_the_chart_unchanged(project, tmp_path):
    changes = FILTERS + "chart:\n  patterns: ['^charts/']\n"
    files = {**WITH_CHART, ".github/changes.yml": changes, "ops/own/a": "1\n"}
    plan, _ = pr(project, tmp_path, files, {"ops/own/a": "2\n"})
    assert plan["parts"]["chart"] == "unchanged"
