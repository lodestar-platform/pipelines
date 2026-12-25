#!/usr/bin/env python3
"""gitleaks over the commits of a pull request, or over the whole history of the default branch.

Usage: secret_scan.py, in the project's checkout with its whole history, gitleaks on PATH.

The rules are gitleaks' own (infra/security/gitleaks.toml). Nothing of the change under test
switches one off: the scan reads the commits through a bare repository, so no file of the checkout
(.gitleaks.toml, .gitleaksignore, .gitattributes) is read; `gitleaks:allow` comments do not count.
The one exception of a project is a fingerprint of one commit's finding in .gitleaksignore of the
default branch. A secret is never printed: only the rule, the place and the fingerprint.

A pull request scans base..head (towards another branch: the default branch..head), also what a
merge commit adds; other events scan every commit of the checkout. gitleaks exits 0 when its git
fails, so a run counts only when it names at least as many commits as add lines.

Environment: EVENT_NAME, BASE_SHA, BASE_REF, DEFAULT_BRANCH, HEAD_SHA; GITHUB_STEP_SUMMARY.
Exit codes: 0 clean, 1 findings, 3 not scanned, 127 no gitleaks.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from scan_guard import Refused, commit_of, content, git, pull_request, shown, summary, trusted

OWN = Path(__file__).resolve().parents[1]
IGNORE = ".gitleaksignore"
FINGERPRINT = re.compile(r"[0-9a-f]{40}:[^:]+:[A-Za-z0-9_-]+:\d+")
# --text: a file that git calls binary is scanned too. remerge: what a merge commit itself adds.
LOG = ["--text", "--full-history", "--diff-merges=remerge"]


def commits() -> list[str]:
    """The arguments of git log that name what has to be scanned."""
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise Refused("the checkout is shallow: fetch the whole history")
    if not pull_request():
        return [commit_of("HEAD")]
    head = os.environ.get("HEAD_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise Refused("HEAD_SHA is not a full commit")
    return [f"{trusted()}..{commit_of(head)}"]


def adding(scope: list[str]) -> tuple[int, int]:
    """How many commits there are, and how many of them add a line."""
    if git("rev-list", "--min-parents=3", *scope):
        raise Refused("a merge of more than two parents cannot be scanned")
    count = int(git("rev-list", "--count", *scope))
    log = git("log", "-p", "-U0", "--format=%x00%x00", *LOG, *scope)
    added = re.compile(rb"(?m)^@@ .*\n(?:[-\\].*\n)*\+")
    return count, sum(1 for one in log.split(b"\0\0") if added.search(one))


def accepted(work: Path) -> None:
    """The fingerprints of the default branch; an entry that is none is dropped and named."""
    text = (content(trusted(), IGNORE) or b"").decode("utf-8", "replace")
    lines = [li.strip() for li in text.splitlines() if li.strip() and li.strip()[0] != "#"]
    kept = [li for li in lines if FINGERPRINT.fullmatch(li)]
    for line in sorted(set(lines) - set(kept)):
        summary(f"`{IGNORE}`: not a fingerprint of one commit, so not used: `{shown(line)}`")
    if kept:
        summary(f"`{IGNORE}` of the default branch: {len(kept)} finding(s) accepted")
    if content("HEAD", IGNORE) != content(trusted(), IGNORE):
        summary(f"`{IGNORE}` differs from the default branch: it counts after its merge")
    (work / "ignore").write_text("".join(f"{li}\n" for li in kept), encoding="utf-8")


def scan(work: Path, gitleaks: str) -> int:
    scope = commits()
    count, expected = adding(scope)
    if not count:
        raise Refused("no commit to scan")
    accepted(work)
    # Only the objects of the checkout: a bare repository has no files that could steer the scan.
    bare = work / "repo.git"
    git("init", "--quiet", "--bare", str(bare))
    objects = git("rev-parse", "--path-format=absolute", "--git-path", "objects").strip()
    (bare / "objects/info/alternates").write_bytes(objects + b"\n")
    report = work / "report.json"
    argv = [gitleaks, "git", "--config", str(OWN / "infra/security/gitleaks.toml")]
    argv += ["--gitleaks-ignore-path", str(work / "ignore"), "--ignore-gitleaks-allow"]
    argv += ["--redact", "--no-banner", "--no-color", "--report-format", "json"]
    argv += ["--report-path", str(report), f"--log-opts={' '.join([*LOG, *scope])}", str(bare)]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITLEAKS_", "GIT_"))}
    env |= {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    done = subprocess.run(
        argv, cwd=work, env=env, capture_output=True, text=True, errors="replace", check=False
    )
    log = done.stdout + done.stderr
    scanned = re.search(r"\b(\d+) commits scanned", log)
    for line in log.splitlines():
        print(f"gitleaks: {shown(line)}")
    if done.returncode not in (0, 1) or re.search(r"\b(ERR|FTL)\b|fatal:", log):
        raise Refused(f"gitleaks failed (exit {done.returncode})")
    if not scanned or int(scanned[1]) < expected:
        raise Refused(f"gitleaks did not scan the {expected} commit(s) that add lines")
    try:
        found = json.loads(report.read_text(encoding="utf-8"))
        rows = [(one["RuleID"], one["File"], one["StartLine"], one["Fingerprint"]) for one in found]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise Refused("gitleaks left no readable report") from error
    if bool(rows) != bool(done.returncode):
        raise Refused(f"gitleaks ended with {done.returncode} and {len(rows)} finding(s)")
    for rule, name, line, fingerprint in rows:
        summary(f"secret ({shown(rule)}) in `{shown(name)}:{line}`: `{shown(fingerprint)}`")
    summary(f"secret-scan: {count} commit(s), {len(rows)} finding(s)")
    return 1 if rows else 0


def main() -> int:
    gitleaks = shutil.which("gitleaks")
    if not gitleaks:
        summary("secret-scan: no gitleaks, nothing was scanned")
        return 127
    try:
        with tempfile.TemporaryDirectory() as work:
            return scan(Path(work), gitleaks)
    except Exception as error:  # not scanned is never green
        summary(f"secret-scan: not scanned: {shown(error)}")
        return 3


if __name__ == "__main__":
    sys.exit(main())
