#!/usr/bin/env python3
"""The sast gate: which languages CodeQL scans, and whether it found something new.

Usage:
  sast.py languages    in the project's checkout with its whole history; writes `languages`, a JSON
                       list, to GITHUB_OUTPUT. A project with none of LANGUAGES is refused
  sast.py clear        in the checkout, before CodeQL starts: removes the project's CodeQL settings
  sast.py judge LANGUAGE FOLDER LEVEL OUT
                       in the checkout with its whole history: the verdict on the one SARIF
                       file in FOLDER, copied to OUT when it is that of a finished scan.
                       LEVEL is `high` (a new finding from high on blocks) or `none` (every
                       finding is only reported)

A finding is new when the newest CodeQL analysis of the default branch for this language, made for
another commit than this one, does not hold the same rule and fingerprint as many times. That
analysis holds every open and every dismissed alert, and no fixed one. When it cannot be read,
every finding counts as new. A comment in the code (`suppressions`) changes nothing.

A file of the language that CodeQL did not read, or not in full, is red when the pull request
changes it, else a warning. A result that does not list the files it read is red.

Environment: `languages` and `judge`: as scan_guard.py. `judge` also: GITHUB_API_URL,
GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_TOKEN (security-events: read). All: GITHUB_STEP_SUMMARY.
Exit codes: 0 done; 1 a new finding that blocks; 2 misuse, or a scan that did not finish.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

from scan_guard import Refused, files, git, output, pull_request, removed, shown, summary, trusted

LANGUAGES = {
    "python": (".py",),
    "javascript-typescript": tuple(".js .jsx .mjs .cjs .ts .tsx .mts .cts .vue".split()),
}
# Languages that CodeQL knows and this gate does not scan: they are named.
OTHERS = tuple(".c .cc .cpp .cs .go .java .kt .rb .rs .swift".split())
CONFIG_FOLDER = ".github/codeql"
CONFIG_NAME = "codeql-database.yml"
# How the ids of CodeQL's notes about single files end.
READ = "/successfully-extracted-files"
UNREAD = ("/extraction-warnings", "/extraction-errors")
# What CodeQL leaves out in every project; also in docs/gates.md.
LEFT_OUT = {"javascript-typescript": re.compile(r"(^|/)node_modules/|[.-]min\.js$")}
LEVELS = ("high", "none")
HIGH = 7.0
LISTED = 50


def languages() -> None:
    head, base = files("HEAD"), files(trusted())
    found = []
    for name, ends in LANGUAGES.items():
        there = [any(n.lower().endswith(ends) for n in commit) for commit in (head, base)]
        if there[0]:
            found.append(name)
        elif there[1]:
            removed(f"every {name} file")
    for end in OTHERS:
        if any(name.lower().endswith(end) for name in head):
            summary(f"CodeQL: `{end}` files are not scanned by this gate")
    if not found:
        raise Refused(f"no file of {' or '.join(LANGUAGES)}: nothing to scan")
    output(languages=json.dumps(found))


def clear() -> None:
    """A link is removed, not what it points at."""
    names = [name for name in files("HEAD") if name.rpartition("/")[2] == CONFIG_NAME]
    for name in [CONFIG_FOLDER, *names]:
        path = Path(name)
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        elif os.path.lexists(path):
            path.unlink()
        else:
            continue
        summary(f"`{shown(name)}` is removed before the scan: CodeQL runs with the shared settings")


def finished(folder: Path) -> tuple[Path, dict]:
    """The one SARIF file and its one run; refused unless it is that of a whole CodeQL scan."""
    found = sorted(folder.glob("*.sarif"))
    if len(found) != 1:
        raise Refused(f"{len(found)} result files instead of one: the scan did not finish")
    runs = json.loads(found[0].read_text(encoding="utf-8"))["runs"]
    if len(runs) != 1 or runs[0]["tool"]["driver"]["name"] != "CodeQL":
        raise Refused("the result file is not that of one CodeQL scan")
    run = runs[0]
    if not isinstance(run["results"], list) or not rules_of(run):
        raise Refused("the result file names no rule or no list of results: nothing was looked for")
    if not run["invocations"]:
        raise Refused("the result file does not say that the scan finished")
    for one in run["invocations"]:
        if one["executionSuccessful"] is not True:
            raise Refused("CodeQL says that the scan failed")
        for note in one.get("toolExecutionNotifications", []):
            if note.get("level") == "error" and not (kind(note).endswith(UNREAD) and about(note)):
                raise Refused(f"CodeQL could not read everything: {note['message'].get('text')}")
    return found[0], run


def kind(note: dict) -> str:
    return note.get("descriptor", {}).get("id", "")


def about(note: dict) -> list[str]:
    """The files that a note names; SARIF writes them as addresses."""
    places = [one["physicalLocation"]["artifactLocation"] for one in note.get("locations", [])]
    return [urllib.parse.unquote(one["uri"], errors="surrogateescape") for one in places]


def unread(language: str, run: dict) -> bool:
    """Name the language's files that CodeQL did not read in full; whether one of them blocks."""
    notes = [n for one in run["invocations"] for n in one.get("toolExecutionNotifications", [])]
    read = {name for note in notes if kind(note).endswith(READ) for name in about(note)}
    read -= {name for note in notes if kind(note).endswith(UNREAD) for name in about(note)}
    ours = [name for name in files("HEAD") if name.lower().endswith(LANGUAGES[language])]
    pattern = LEFT_OUT.get(language)
    left = [name for name in ours if pattern and pattern.search(name)]
    for name in left[:LISTED]:
        summary(f"`{shown(name)}`: CodeQL reads no file of this kind")
    ours = [name for name in ours if name not in left]
    if ours and not any(kind(note).endswith(READ) and about(note) for note in notes):
        raise Refused("the result names no file that CodeQL read")
    changed: set[str] = set()
    if pull_request():
        argv = ("diff-tree", "-r", "-z", "--no-renames", "--name-only", trusted(), "HEAD")
        changed = set(git(*argv).decode("utf-8", "surrogateescape").split("\0"))
    missing = sorted((name for name in ours if name not in read), key=lambda n: n not in changed)
    for name in missing[:LISTED]:
        mine = name in changed
        line = f"`{shown(name)}` was not read (in full) by CodeQL"
        line += ", and this pull request changes it" if mine else ""
        print(f"::{'error' if mine else 'warning'} title=File not scanned::{line}")
        summary(line)
    if len(missing) > LISTED:
        summary(f"and {len(missing) - LISTED} more files that were not read")
    return any(name in changed for name in missing)


def rules_of(run: dict) -> dict[str, dict]:
    tool = run["tool"]
    parts = [tool["driver"], *tool.get("extensions", [])]
    return {rule["id"]: rule for part in parts for rule in part.get("rules", [])}


def rule_id(result: dict) -> str:
    return result.get("ruleId") or result["rule"]["id"]


def serious(result: dict, rules: dict[str, dict]) -> bool:
    """High or critical; so is a finding whose level cannot be read."""
    rule = rules.get(rule_id(result))
    if rule is None:
        return True
    severity = rule.get("properties", {}).get("security-severity")
    if severity is None:
        level = result.get("level") or rule.get("defaultConfiguration", {}).get("level")
        return level == "error"
    try:
        return not float(severity) < HIGH
    except (TypeError, ValueError):
        return True


def key(result: dict) -> tuple[str, str] | None:
    mark = result.get("partialFingerprints", {}).get("primaryLocationLineHash")
    return (rule_id(result), mark) if mark else None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """The token goes to GitHub's API only."""

    def redirect_request(self, *args):
        return None


def fetch(path: str, accept: str) -> object:
    base, repository = os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"]
    headers = {"Accept": accept, "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"}
    request = urllib.request.Request(
        f"{base}/repos/{repository}/code-scanning/analyses{path}", headers=headers
    )
    for wait in (5, 15, None):
        try:
            with urllib.request.build_opener(NoRedirect).open(request, timeout=60) as answer:
                return json.load(answer)
        except (OSError, ValueError) as error:
            # A refusal stays one; anything else may be over in a moment.
            if wait is None or getattr(error, "code", 500) < 500:
                raise
            time.sleep(wait)
    raise AssertionError


def known(language: str) -> list[dict]:
    """The findings that the default branch holds."""
    query = {
        "ref": f"refs/heads/{os.environ['DEFAULT_BRANCH']}",
        "tool_name": "CodeQL",
        "per_page": "100",
    }
    listed = fetch(f"?{urllib.parse.urlencode(query)}", "application/vnd.github+json")
    for one in listed:  # the newest first
        ours = one["category"].endswith(f"/language:{language}")
        if ours and one["commit_sha"] != os.environ["GITHUB_SHA"]:
            data = fetch(f"/{int(one['id'])}", "application/sarif+json")
            summary(f"compared with the default branch at `{shown(one['commit_sha'])[:12]}`")
            found = [result for run in data["runs"] for result in run["results"]]
            for result in found:
                key(result)  # an answer of another shape is no comparison
            return found
    raise Refused("the default branch has no earlier analysis of this language")


def file_of(result: dict) -> str:
    return place(result).rpartition(":")[0]


def place(result: dict) -> str:
    try:
        found = result["locations"][0]["physicalLocation"]
        return f"{found['artifactLocation']['uri']}:{found['region']['startLine']}"
    except (KeyError, IndexError, TypeError):
        return "no place"


def judge(language: str, folder: str, level: str, out: str) -> int:
    if level not in LEVELS:
        raise Refused(f"the level is one of {', '.join(LEVELS)}")
    if language not in LANGUAGES:
        raise Refused(f"the language is one of {', '.join(LANGUAGES)}")
    file, run = finished(Path(folder))
    blind = unread(language, run)
    rules = rules_of(run)
    high = [result for result in run["results"] if serious(result, rules)]
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(file, out)
    before: list[dict] = []
    if high:
        try:
            before = known(language)
        except Exception as error:  # nothing to compare with never makes a finding old
            summary(f"**every finding counts as new:** no comparison ({shown(error)})")
    old, new = Counter(key(result) for result in before), []
    for one, found in Counter(key(result) for result in high).items():
        more = found if one is None else found - old[one]
        if more > 0:
            places = [result for result in high if key(result) == one]
            new.append((more, places))
            continue
        there = {file_of(result) for result in before if key(result) == one}
        for result in high:
            if key(result) == one and file_of(result) not in there:
                line = f"known `{shown(rule_id(result))}` is now in `{shown(place(result))}`"
                line += f", on the default branch in `{shown(', '.join(sorted(there)))}`"
                print(f"::warning title=Known CodeQL finding in another file::{line}")
                summary(line)
    count = sum(more for more, _ in new)
    summary(
        f"CodeQL {language}: {len(run['results'])} findings, {len(high)} high or critical, "
        f"{count} new of these"
    )
    mark = "error" if level == "high" else "warning"
    for more, places in new[:LISTED]:
        where = ", ".join(place(result) for result in places[:5])
        line = f"{more} new `{shown(rule_id(places[0]))}` in `{shown(where)}`"
        print(f"::{mark} title=New CodeQL finding::{line}")
        summary(line)
    if len(new) > LISTED:
        summary(f"and {len(new) - LISTED} more; the artifact holds all")
    if new and level == "none":
        summary("this profile only reports findings")
    if blind:
        raise Refused("a file that this pull request changes was not scanned")
    return 1 if new and level == "high" else 0


def main(argv: list[str]) -> int:
    try:
        if argv == ["languages"]:
            languages()
            return 0
        if argv == ["clear"]:
            clear()
            return 0
        if len(argv) == 5 and argv[0] == "judge":
            return judge(*argv[1:])
        print(__doc__.partition("\n\nA finding")[0], file=sys.stderr)
    except Exception as error:  # a result that cannot be judged is not green
        print(f"::error title=CodeQL::{shown(error)}")
        summary(f"**CodeQL gave no verdict:** {shown(error)}")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
