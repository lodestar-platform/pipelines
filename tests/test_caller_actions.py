"""policy/caller-actions.txt is what a project copies into its Actions allow-list.

GitHub checks nested `uses:` too, so a project that calls a shared workflow must allow every
workflow and action that workflow reaches. A line that is new since the newest release must be named
in CHANGELOG.md, or a caller with an allow-list is red after the update."""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
LISTED = ROOT / "policy/caller-actions.txt"
SELF = "lodestar-platform/pipelines"


def used(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                yield value
            yield from used(value)
    elif isinstance(node, list):
        for value in node:
            yield from used(value)


def reached() -> set[str]:
    """Every workflow and action behind the workflows that a project may call."""
    found: set[str] = set()
    todo = sorted((ROOT / ".github/workflows").glob("reusable-*.yml"))
    assert len(todo) > 10
    while todo:
        path = todo.pop()
        name = path.parent if path.name == "action.yml" else path
        line = f"{SELF}/{name.relative_to(ROOT)}@*"
        if line in found:
            continue
        found.add(line)
        for uses in used(yaml.safe_load(path.read_text())):
            own = re.fullmatch(r"(?:\./|\$/)(.+)", uses)
            if not own:
                found.add(f"{uses.partition('@')[0]}@*")
                continue
            target = ROOT / own[1]
            todo.append(target if target.suffix == ".yml" else target / "action.yml")
    return found


def test_the_list_for_callers_is_what_the_shared_workflows_reach():
    lines = LISTED.read_text().splitlines()
    listed = [line for line in lines if line and not line.startswith("#")]
    assert listed == sorted(reached())


def git(root: Path, *args: str) -> str:
    cmd = ["git", "-C", str(root), *args]
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def section(log: str, title: str) -> str:
    found = re.search(
        rf"^## \[{re.escape(title)}\].*?$(.*?)(?=^## \[|\Z)", log, re.MULTILINE | re.DOTALL
    )
    return found[1] if found else ""


def unnamed(root: Path) -> list[str]:
    """The lines new since the newest release tag that CHANGELOG.md does not name."""
    shallow = git(root, "rev-parse", "--is-shallow-repository").strip() == "true"
    tags = git(root, "tag", "--list", "v[0-9]*", "--merged", "HEAD", "--sort=-v:refname").split()
    if shallow or not tags:
        why = "needs the whole history and the release tags (fetch-depth: 0, or git fetch --tags)"
        if os.environ.get("CI"):
            pytest.fail(why)
        pytest.skip(why)
    released = git(root, "show", f"{tags[0]}:policy/caller-actions.txt").splitlines()
    now = (root / "policy/caller-actions.txt").read_text().splitlines()
    log = (root / "CHANGELOG.md").read_text()
    text = section(log, "Unreleased")
    version = json.loads((root / ".release-please-manifest.json").read_text())["."]
    if f"v{version}" not in tags:  # the release commit: its entries are already under the version
        text += section(log, version)
    missing = []
    for line in sorted(set(now) - set(released)):
        name = line.removesuffix("@*").rsplit("/", 1)[-1]
        if (
            line
            and not line.startswith("#")
            and not re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text)
        ):
            missing.append(line)
    return missing


def test_the_changelog_names_the_lines_that_are_new_for_callers():
    why = "name each under [Unreleased] in CHANGELOG.md: callers add it to their allow-list"
    assert unnamed(ROOT) == [], why


def write(root: Path, version: str, log: str) -> None:
    (root / "CHANGELOG.md").write_text(log)
    (root / ".release-please-manifest.json").write_text(json.dumps({".": version}))


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A released repository: one line in the list, tagged v1.0.0."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "t")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "t@example.invalid")
    root = tmp_path / "repo"
    (root / "policy").mkdir(parents=True)
    (root / "policy/caller-actions.txt").write_text("o/r/old@*\n")
    write(root, "1.0.0", "## [Unreleased]\n")
    git(root, "init", "-q")
    git(root, "add", "policy", "CHANGELOG.md", ".release-please-manifest.json")
    git(root, "commit", "-qm", "one")
    git(root, "tag", "v1.0.0")
    git(root, "commit", "-qm", "two", "--allow-empty")
    return root


def test_directly_after_a_release_nothing_is_asked(repo):
    assert unnamed(repo) == []


@pytest.mark.parametrize(
    ("version", "log", "want"),
    [
        ("1.0.0", "## [Unreleased]\n", ["o/r/new-one@*"]),
        ("1.0.0", "## [Unreleased]\n\n- `new-one-more`\n", ["o/r/new-one@*"]),
        ("1.0.0", "## [Unreleased]\n\n## [1.0.0] - d\n\n- `new-one`\n", ["o/r/new-one@*"]),
        ("1.0.0", "## [Unreleased]\n\n- Allow `new-one`.\n", []),
        ("1.1.0", "## [Unreleased]\n\n## [1.1.0] - d\n\n- `new-one`\n", []),
        ("1.1.0", "## [Unreleased]\n\n## [1.1.0] - d\n\n- other\n", ["o/r/new-one@*"]),
    ],
)
def test_a_new_line_must_be_named(repo, version, log, want):
    (repo / "policy/caller-actions.txt").write_text("o/r/new-one@*\no/r/old@*\n")
    write(repo, version, log)
    assert unnamed(repo) == want


OUTCOMES = [("true", pytest.fail.Exception), ("", pytest.skip.Exception)]


@pytest.mark.parametrize(("ci", "outcome"), OUTCOMES)
@pytest.mark.parametrize("kind", ["no tags", "shallow"])
def test_without_the_tags_it_fails_in_ci_and_skips_elsewhere(
    repo, tmp_path, monkeypatch, kind, ci, outcome
):
    monkeypatch.setenv("CI", ci)
    if kind == "no tags":
        git(repo, "tag", "-d", "v1.0.0")
    else:
        git(tmp_path, "clone", "-q", "--depth=1", repo.as_uri(), "shallow")
        repo = tmp_path / "shallow"
    with pytest.raises(outcome, match="release tags"):
        unnamed(repo)
