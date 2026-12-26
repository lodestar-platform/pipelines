"""scripts/release/cut_changelog.py: cut [Unreleased] into a dated version section."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts" / "release"))

from cut_changelog import EXIT_REFUSED, AlreadyCut, CutError, cut  # noqa: E402

CLI = REPO / "scripts" / "release" / "cut_changelog.py"
HEAD = "# Changelog\n\n---\n\n## [Unreleased]\n\n<!-- notes\n     more -->\n\n"
OLD = "## [1.0.0] - 2026-01-01\n\n- old\n"
DOC = HEAD + "### Added\n\n- thing\n\n" + OLD


def test_cut_inserts_the_heading_after_the_comment() -> None:
    want = HEAD + "## [1.1.0] - 2026-02-03\n\n### Added\n\n- thing\n\n" + OLD
    assert cut(DOC, "1.1.0", "2026-02-03") == want


def test_cut_without_a_comment_block() -> None:
    head = "## [Unreleased]\n\n"
    want = head + "## [1.1.0] - 2026-02-03\n\n### Added\n\n- x\n"
    assert cut(head + "### Added\n\n- x\n", "1.1.0", "2026-02-03") == want


def test_prerelease_version() -> None:
    assert "## [1.2.3-rc.1] - 2026-02-03\n" in cut(DOC, "1.2.3-rc.1", "2026-02-03")


def test_cutting_twice_is_already_cut() -> None:
    once = cut(DOC, "1.1.0", "2026-02-03")
    with pytest.raises(AlreadyCut):
        cut(once, "1.1.0", "2026-02-04")
    with pytest.raises(AlreadyCut):
        cut(DOC, "1.0.0", "2026-02-04")


@pytest.mark.parametrize("version", ["1.2.3-rc-1", "1.2.3+build.5", "1.2.3-rc.1+b-2"])
def test_semver_prerelease_and_build_versions(version: str) -> None:
    assert f"## [{version}] - 2026-02-03\n" in cut(DOC, version, "2026-02-03")


def test_a_bare_subheading_is_nothing_under_unreleased() -> None:
    with pytest.raises(CutError, match=r"nothing under .Unreleased."):
        cut(HEAD + "### Changed\n\n" + OLD, "1.1.0", "2026-02-03")


def test_a_longer_version_is_not_already_cut() -> None:
    assert cut(DOC.replace("1.0.0", "1.1.0-rc.1"), "1.1.0", "2026-02-03")


@pytest.mark.parametrize(
    ("text", "version", "date", "msg"),
    [
        (DOC.replace("\n", "\r\n"), "1.1.0", "2026-02-03", "carriage"),
        (DOC.replace("[Unreleased]", "[Next]"), "1.1.0", "2026-02-03", "Unreleased"),
        (DOC.replace("-->", ""), "1.1.0", "2026-02-03", "comment"),
        (DOC, "1.1", "2026-02-03", "version"),
        (DOC, "v1.1.0", "2026-02-03", "version"),
        (DOC, "1.1.0", "2026-2-3", "date"),
        (HEAD + OLD, "1.1.0", "2026-02-03", "nothing under .Unreleased."),
        (HEAD, "1.1.0", "2026-02-03", "nothing under .Unreleased."),
    ],
)
def test_refusals(text: str, version: str, date: str, msg: str) -> None:
    with pytest.raises(CutError, match=msg):
        cut(text, version, date)


def _with_an_entry(text: str) -> str:
    """The changelog plus one entry under [Unreleased], which is empty right after every cut."""
    return text.replace("## [Unreleased]\n", "## [Unreleased]\n\n### Changed\n\n- An entry.\n", 1)


def test_cutting_the_real_changelog_loses_and_doubles_nothing() -> None:
    text = _with_an_entry((REPO / "CHANGELOG.md").read_text(encoding="utf-8"))
    out = cut(text, "99.0.0", "2099-01-01")
    lines = out.split("\n")
    i = lines.index("## [99.0.0] - 2099-01-01")
    assert lines[i - 2 : i] == ["## [Unreleased]", ""]
    assert lines[i - 1] == lines[i + 1] == ""
    assert lines[i + 2].startswith("### ")
    del lines[i : i + 2]
    assert "\n".join(lines) == text
    with pytest.raises(AlreadyCut):
        cut(out, "99.0.0", "2099-01-02")
    with pytest.raises(CutError, match="nothing under"):
        cut(out, "99.0.1", "2099-01-02")


def test_the_changelog_has_a_section_for_the_released_version() -> None:
    """The release pull request's CI is red until the changelog is cut (0.0.0: no release yet)."""
    version = json.loads((REPO / ".release-please-manifest.json").read_text())["."]
    log = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    assert version == "0.0.0" or f"\n## [{version}]" in log


def test_release_please_keeps_its_hands_off_the_changelog() -> None:
    config = json.loads((REPO / "release-please-config.json").read_text())
    assert config["skip-changelog"] is True
    assert config["draft"] is True


def test_the_release_workflow_has_no_more_rights_than_it_needs() -> None:
    flow = yaml.safe_load((REPO / ".github/workflows/release-please.yml").read_text())
    assert flow["permissions"] == {}
    job = flow["jobs"]["release-please"]
    assert job["permissions"] == {"contents": "read"}
    assert job["environment"] == "release"
    token = job["steps"][0]["with"]
    assert {k: v for k, v in token.items() if k.startswith("permission-")} == {
        "permission-contents": "write",
        "permission-pull-requests": "write",
        "permission-issues": "write",
    }
    runs = {s["name"]: s for s in job["steps"] if "name" in s}
    cut_step = runs["Cut the changelog on the release pull request"]
    assert cut_step["if"] == "steps.rp.outputs.pr != ''"
    assert "cut-release-pr.sh" in cut_step["run"]
    notes_step = runs["Write the release notes from the changelog"]
    assert notes_step["if"] == "steps.rp.outputs.release_created == 'true'"
    assert "release_notes.py" in notes_step["run"]


def test_cli(tmp_path: Path) -> None:
    f = tmp_path / "CHANGELOG.md"
    f.write_text(DOC, encoding="utf-8")

    def run() -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(CLI), "--version", "1.1.0", "--date", "2026-02-03", str(f)],
            capture_output=True,
            text=True,
            check=False,
        )

    first = run()
    assert (first.returncode, first.stdout) == (0, "cut: [1.1.0] - 2026-02-03\n")
    cut_text = f.read_text(encoding="utf-8")
    again = run()
    assert (again.returncode, again.stdout) == (3, "already cut: [1.1.0]\n")
    assert f.read_text(encoding="utf-8") == cut_text
    f.write_text(HEAD + OLD, encoding="utf-8")
    bad = run()
    assert bad.returncode == EXIT_REFUSED
    assert "nothing under" in bad.stderr
    assert f.read_text(encoding="utf-8") == HEAD + OLD
