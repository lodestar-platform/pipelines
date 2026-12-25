"""The secret scan: it scans the commits it must, and nothing of a pull request silences it."""

import subprocess
import sys
from pathlib import Path

import pytest
from scan_repo import Repo, token

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def scan(repo: Repo, event: dict, path: str | None = None):
    env = {**repo.env, **event}
    env["GITHUB_STEP_SUMMARY"] = str(repo.path.parent / "summary")
    env["PATH"] = path or f"{ROOT / '.tools' / 'bin'}:{env['PATH']}"
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts/secret_scan.py")],
        cwd=repo.path,
        env=env,
        capture_output=True,
        text=True,
    )


def said(done) -> str:
    return done.stdout + done.stderr


def test_a_clean_pull_request_and_main_pass(repo):
    base = repo.commit({"a": "a\n"})
    repo.git("checkout", "-qb", "change")
    repo.commit({"b": "b\n"})
    for event in (repo.pull_request(base), repo.main()):
        done = scan(repo, event)
        assert done.returncode == 0, said(done)


def test_a_secret_added_and_removed_in_a_pull_request_is_found_and_not_printed(repo):
    base = repo.commit({"a": "a\n"})
    secret = token()
    repo.commit({"x.env": f"t={secret}\n"})
    repo.commit({"x.env": None})
    done = scan(repo, repo.pull_request(base))
    assert done.returncode == 1, said(done)
    assert "x.env" in done.stdout and secret not in said(done)
    assert secret not in (repo.path.parent / "summary").read_text()


def test_a_pull_request_scans_only_its_own_commits_and_main_the_whole_history(repo):
    repo.commit({"x": f"t={token()}\n"})
    base = repo.commit({"x": None})
    repo.commit({"b": "b\n"})
    assert scan(repo, repo.pull_request(base)).returncode == 0
    assert scan(repo, repo.main()).returncode == 1


def test_towards_another_branch_the_range_starts_at_the_default_branch(repo):
    base = repo.commit({"a": "a\n"})
    repo.git("update-ref", "refs/remotes/origin/main", base)
    other = repo.commit({"x": f"t={token()}\n"})
    repo.commit({"b": "b\n"})
    done = scan(repo, {**repo.pull_request(other), "BASE_REF": "other"})
    assert done.returncode == 1, said(done)


SILENCERS = {
    "an allow comment": lambda t: {"x": f"t={t} # gitleaks:allow\n"},
    "a config file": lambda t: {
        "x": f"t={t}\n",
        ".gitleaks.toml": "[[allowlists]]\npaths = ['.*']\n",
    },
    "attributes": lambda t: {"x": f"t={t}\n", ".gitattributes": "x -diff\nx binary\n"},
    "a NUL byte": lambda t: {"x": f"\0\nt={t}\n"},
}


@pytest.mark.parametrize("name", list(SILENCERS))
def test_nothing_of_the_pull_request_silences_the_scan(repo, name):
    base = repo.commit({"a": "a\n"})
    repo.commit(SILENCERS[name](token()))
    done = scan(repo, repo.pull_request(base))
    assert done.returncode == 1, said(done)


def fingerprint(repo: Repo, commit: str) -> str:
    return f"{commit}:x:github-pat:1\n"


def test_an_ignore_entry_counts_from_the_base_only(repo):
    base = repo.commit({"a": "a\n"})
    leak = repo.commit({"x": f"t={token()}\n"})
    repo.commit({".gitleaksignore": "# why\n" + fingerprint(repo, leak)})
    done = scan(repo, repo.pull_request(base))
    assert done.returncode == 1, said(done)
    assert ".gitleaksignore" in done.stdout
    assert scan(repo, repo.main()).returncode == 0
    # The same entry, merged into the default branch first.
    repo.git("checkout", "-qb", "main2", base)
    listed = repo.commit({".gitleaksignore": "# why\n" + fingerprint(repo, leak)})
    repo.git("merge", "-q", "--no-ff", "-m", "m", "main")
    done = scan(repo, repo.pull_request(listed))
    assert done.returncode == 0, said(done)


def test_an_ignore_entry_that_is_no_fingerprint_of_a_commit_is_dropped(repo):
    base = repo.commit({".gitleaksignore": "x:github-pat:1\n"})
    repo.commit({"x": f"t={token()}\n"})
    done = scan(repo, repo.pull_request(base))
    assert done.returncode == 1, said(done)


def test_a_secret_written_into_a_merge_commit_is_found(repo):
    base = repo.commit({"a": "a\n"})
    repo.git("checkout", "-qb", "side")
    repo.commit({"s": "s\n"})
    repo.git("checkout", "-q", "main")
    repo.commit({"b": "b\n"})
    repo.git("merge", "-q", "--no-ff", "--no-commit", "side")
    repo.commit({"m": f"t={token()}\n"})
    done = scan(repo, repo.pull_request(base))
    assert done.returncode == 1, said(done)


def stand_in(repo: Repo, script: str) -> str:
    folder = repo.path.parent / "bin"
    folder.mkdir()
    (folder / "gitleaks").write_text(f"#!/bin/sh\n{script}\n")
    (folder / "gitleaks").chmod(0o755)
    return f"{folder}:{repo.env['PATH']}"


REPORT = 'while [ $# -gt 0 ]; do [ "$1" = --report-path ] && echo "[]" >"$2"; shift; done\n'


@pytest.mark.parametrize(
    "script",
    [
        # What gitleaks does when its git fails: exit 0 and "no leaks found".
        REPORT + "echo 'ERR [git] fatal: bad revision' >&2; echo 'INF 0 commits scanned.' >&2",
        REPORT + "echo 'INF 0 commits scanned.' >&2",
        "echo 'INF 1 commits scanned.' >&2",
        REPORT + "true",
        "exit 1",
        "exit 126",
    ],
)
def test_a_run_that_did_not_scan_is_not_green(repo, script):
    base = repo.commit({"a": "a\n"})
    repo.commit({"b": "b\n"})
    done = scan(repo, repo.pull_request(base), stand_in(repo, script))
    assert done.returncode == 3, said(done)


def test_without_gitleaks_the_exit_is_127(repo, tmp_path):
    base = repo.commit({"a": "a\n"})
    repo.commit({"b": "b\n"})
    only_git = tmp_path / "only"
    only_git.mkdir()
    (only_git / "git").symlink_to("/usr/bin/git")
    assert scan(repo, repo.pull_request(base), str(only_git)).returncode == 127


@pytest.mark.parametrize("change", [{"BASE_SHA": ""}, {"HEAD_SHA": ""}, {"EVENT_NAME": "release"}])
def test_a_missing_range_is_refused(repo, change):
    base = repo.commit({"a": "a\n"})
    repo.commit({"b": "b\n"})
    done = scan(repo, {**repo.pull_request(base), **change})
    assert done.returncode == 3, said(done)


def test_an_empty_range_and_a_shallow_checkout_are_refused(repo, tmp_path):
    base = repo.commit({"a": "a\n"})
    assert scan(repo, repo.pull_request(base)).returncode == 3
    repo.commit({"b": "b\n"})
    shallow = tmp_path / "shallow"
    repo.git("clone", "-q", "--depth=1", f"file://{repo.path}", str(shallow))
    repo.path = shallow
    assert scan(repo, repo.main()).returncode == 3


def test_a_binary_file_before_a_text_file_is_no_false_alarm(repo):
    base = repo.commit({"a": "a\n"})
    repo.commit({"a.png": "\x89PNG\0\0\0\0IHDR\0\0\ny\n", "b.txt": "b\n"})
    repo.commit({"a.png": None})
    done = scan(repo, repo.pull_request(base))
    assert done.returncode == 0, said(done)
    assert "2 commit(s)" in done.stdout


def test_a_count_above_the_commits_with_additions_is_not_green_either(repo):
    base = repo.commit({"a": "a\n"})
    repo.commit({"b": "b\n"})
    script = REPORT + "echo 'INF 2 commits scanned.' >&2"
    done = scan(repo, repo.pull_request(base), stand_in(repo, script))
    assert done.returncode == 3, said(done)


def test_every_kind_of_commit_is_counted_as_gitleaks_counts_it(repo):
    """Removed lines count; a deleted file, a mode change, a rename and an empty file do not."""
    base = repo.commit({"a": "a\nb\n", "gone": "x\n"})
    repo.commit({"a": "a\n"})
    repo.commit({"gone": None})
    repo.commit({"empty": ""})
    (repo.path / "a").chmod(0o755)
    repo.commit()
    repo.git("mv", "a", "moved")
    repo.commit()
    repo.commit({"package-lock.json": "{}\n"})
    repo.commit()
    for event in (repo.pull_request(base), repo.main()):
        done = scan(repo, event)
        assert done.returncode == 0, said(done)
