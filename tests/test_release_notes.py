"""release_notes.py: a release's notes from its CHANGELOG.md section. Offline."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "release" / "release_notes.py"
sys.path.insert(0, str(SCRIPT.parent))

from release_notes import EXIT_REFUSED, NotesError, notes  # noqa: E402

KW = {"repo": "o/r", "tag": "v1.2.3"}


def of(body: str) -> str:
    log = f"## [Unreleased]\n\n## [1.2.3] - d\n\n{body}\n\n## [0.1.0] - d\n\n- old\n"
    return notes(log, "1.2.3", **KW)


def test_the_notes_are_the_version_s_section_alone() -> None:
    assert of("### Added\n\n- x") == "### Added\n\n- x\n"


@pytest.mark.parametrize(
    ("src", "want"),
    [
        ("[a](#x)", "[a](https://github.com/o/r/blob/v1.2.3/CHANGELOG.md#x)"),
        ("[a](./docs/x.md#y)", "[a](https://github.com/o/r/blob/v1.2.3/docs/x.md#y)"),
        ("![a](docs/x.png)", "![a](https://github.com/o/r/raw/v1.2.3/docs/x.png)"),
        ("[a]: docs/x.md", "[a]: https://github.com/o/r/blob/v1.2.3/docs/x.md"),
        ("[a](https://e.com/p)", "[a](https://e.com/p)"),
        ("`[a](#x)`", "`[a](#x)`"),
        ("```\n[a](#x)\n```", "```\n[a](#x)\n```"),
    ],
)
def test_relative_links_point_at_the_tag(src: str, want: str) -> None:
    assert of(src) == want + "\n"


def test_a_missing_or_empty_section_is_refused() -> None:
    with pytest.raises(NotesError, match=r"no \[1\.2\] section"):
        notes("## [1.2.3] - d\n\n- x\n", "1.2", **KW)
    with pytest.raises(NotesError, match="empty"):
        of("")


def test_the_real_changelog_after_a_cut_gives_every_entry() -> None:
    from cut_changelog import cut

    log = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    log = log.replace("## [Unreleased]\n", "## [Unreleased]\n\n- An entry.\n", 1)
    out = notes(cut(log, "99.0.0", "2099-01-01"), "99.0.0", **KW)
    # only what is unreleased: on a release pull request the entries stand under a version
    unreleased = log.split("## [Unreleased]\n", 1)[1].split("\n## [", 1)[0]
    entries = [ln[:20] for ln in unreleased.splitlines() if ln.startswith("- ")]
    assert entries
    assert [ln[:20] for ln in out.splitlines() if ln.startswith("- ")] == entries
    assert len(out) < 125_000  # GitHub's limit for a release body


def test_cli(tmp_path: Path) -> None:
    f = tmp_path / "CHANGELOG.md"
    f.write_text("## [1.2.3] - d\n\n- x\n", encoding="utf-8")

    def run(version: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), "--version", version, "--repo", "o/r"]
            + ["--tag", "v" + version, str(f)],
            capture_output=True,
            text=True,
            check=False,
        )

    good = run("1.2.3")
    assert (good.returncode, good.stdout) == (0, "- x\n")
    bad = run("2.0.0")
    assert bad.returncode == EXIT_REFUSED
    assert "no [2.0.0] section" in bad.stderr
