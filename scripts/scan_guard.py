#!/usr/bin/env python3
"""What the security scans take of a project, so that a pull request cannot silence its own scan.

Usage: scan_guard.py KIND [ARG...], in the project's checkout with its whole history.
  licences          dependency review: the allowed licences (infra/security/grant.yaml, else ours)
                    and the excepted packages (.github/dependency-review-exceptions.txt)
  workflows OUT     the workflows and actions to check, and zizmor's configuration, into OUT
  hardening         infra/security/ci_hardening_lint.py over the project, without osv-coverage
  pins              which rows to check, and whether there are Python locks
  config OUT        the scanners' configuration into OUT/config.yaml
  iac OUT           the same, and the values of the IaC render (ci/scan-iac.yaml)
  verdict NAME REPORT CODE   end with a scanner script's verdict: green needs exit 0 and GREEN

On a pull request every setting is read from the base: from the base commit towards the default
branch, else from the default branch. A comment that skips a check is refused when the base does
not have it. An input that the pull request removes is named. On other events the checkout is the
base.

Environment: EVENT_NAME, BASE_SHA, BASE_REF, DEFAULT_BRANCH; GITHUB_OUTPUT, GITHUB_STEP_SUMMARY.
Exit codes: 0 done, 1 refused, 2 misuse; `verdict` the scanner's, 3 for an exit 0 without GREEN.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

OWN = Path(__file__).resolve().parents[1]
EVENTS = ("pull_request", "push", "schedule", "workflow_dispatch")
CONFIG = "infra/security/config.yaml"
GRANT = "infra/security/grant.yaml"
EXCEPTIONS = ".github/dependency-review-exceptions.txt"
ZIZMOR = (".github/zizmor.yml", ".github/zizmor.yaml", "zizmor.yml", "zizmor.yaml")
ACTIONLINT = (".github/actionlint.yaml", ".github/actionlint.yml")
ZIZMOR_SKIP = r"zizmor:[[:space:]]*ignore"
CHECKOV_SKIP = r"(checkov|bridgecrew|cortex):skip|(checkov\.io|bridgecrew\.(cloud|io))/skip"
VALUES = "ci/scan-iac.yaml"
LOCKS = ("uv.lock", "poetry.lock", "pyproject.toml", "package.json", "pnpm-lock.yaml")
LOCKS += ("package-lock.json", "yarn.lock", "go.mod", "Cargo.lock")


class Refused(Exception):
    pass


def shown(value: object) -> str:
    """Text of the project, safe for a log line and the summary."""
    text = " ".join(str(value).split()).replace("`", "'")
    return text.replace("::", ": :").replace("##[", "# [")[:300]


def summary(line: str) -> None:
    print(line)
    if name := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(name, "a", encoding="utf-8") as out:
            out.write(f"- {line}\n")


def output(**values: str) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.writelines(f"{name}={value}\n" for name, value in values.items())


def removed(name: str) -> None:
    print(f"::warning title=Scan input removed::{shown(name)}: this pull request removes it")
    summary(f"**removed by this pull request:** `{shown(name)}` is no longer scanned or read")


def git(*args: str, codes: tuple[int, ...] = (0,)) -> bytes:
    env = {**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"}
    done = subprocess.run(["git", *args], stdout=subprocess.PIPE, env=env, check=False)
    if done.returncode not in codes:
        raise Refused(f"git {args[0]} failed with {done.returncode}")
    return done.stdout


def commit_of(name: str) -> str:
    found = git("rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}")
    return found.decode().strip()


def pull_request() -> bool:
    event = os.environ.get("EVENT_NAME", "")
    if event not in EVENTS:
        raise Refused(f"no scan for the event {shown(event)!r}")
    return event == "pull_request"


def to_default_branch() -> bool:
    return os.environ.get("BASE_REF", "") == os.environ.get("DEFAULT_BRANCH", "")


def trusted() -> str:
    """The commit whose files the change under test cannot choose."""
    if not pull_request():
        return commit_of("HEAD")
    default = os.environ.get("DEFAULT_BRANCH", "")
    if not default:
        raise Refused("DEFAULT_BRANCH is empty")
    # Towards another branch the base is the author's to choose.
    if not to_default_branch():
        return commit_of(f"refs/remotes/origin/{default}")
    sha = os.environ.get("BASE_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise Refused("BASE_SHA is not a full commit")
    return commit_of(sha)


def files(commit: str) -> dict[str, str]:
    """Each file of the commit and its mode."""
    found = {}
    for record in git("ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0"):
        if record:
            about, _, name = record.partition(b"\t")
            found[name.decode("utf-8", "surrogateescape")] = about.split()[0].decode()
    return found


def content(commit: str, name: str) -> bytes | None:
    """The file in the commit; None when it is not there. A link counts as its target's name."""
    if not git("ls-tree", commit, "--", f":(literal){name}"):
        return None
    return git("cat-file", "blob", f"{commit}:{name}")


def differs(base: str, names: tuple[str, ...], what: str) -> None:
    for name in names:
        if content("HEAD", name) != content(base, name):
            summary(f"`{name}` differs from the default branch: {what}")


def matching(commit: str, pattern: str, names: list[str] | None = None) -> Counter:
    """(file, line) of each line of the commit that matches, whatever git takes the file for."""
    spec = [f":(literal){name}" for name in names] if names is not None else []
    argv = ["grep", "-z", "-a", "-i", "-E", "--full-name", "-e", pattern, commit, "--", *spec]
    found: Counter = Counter()
    for line in git(*argv, codes=(0, 1)).split(b"\n"):
        if b"\0" in line:
            name, _, text = line.partition(b"\0")
            name = name.decode("utf-8", "surrogateescape").removeprefix(f"{commit}:")
            found[name, text.decode("utf-8", "replace").strip()] += 1
    return found


def refuse_new(base: str, pattern: str, names: list[str] | None = None) -> None:
    head = matching("HEAD", pattern, names)
    old = matching(base, pattern, names) if pull_request() else Counter()
    if not pull_request():
        for name in sorted({name for name, _ in head}):
            summary(f"not checked in full: `{shown(name)}` holds a comment that skips a check")
        return
    if new := sorted(head - old):
        raise Refused(
            "a pull request cannot add a comment that skips a check; merge it to the default "
            f"branch first: {', '.join(sorted({shown(name) for name, _ in new}))}"
        )


def licences(_: list[str]) -> None:
    import yaml

    base = trusted()
    grant = content(base, GRANT)
    if grant is None:
        grant = (OWN / GRANT).read_bytes()
    try:
        allow = [str(name) for name in yaml.safe_load(grant)["allow"]]
    except (yaml.YAMLError, KeyError, TypeError) as error:
        raise Refused(f"{GRANT} of the base: no list `allow`") from error
    # SPDX names only: the action refuses the free-text names that the file also lists.
    allow = [name for name in allow if re.fullmatch(r"[A-Za-z0-9.+-]+", name)]
    if not allow:
        raise Refused(f"{GRANT} of the base allows no SPDX licence")
    text = (content(base, EXCEPTIONS) or b"").decode("utf-8", "replace")
    excepted = [li.strip() for li in text.splitlines() if li.strip() and li.strip()[0] != "#"]
    if not all(re.fullmatch(r"pkg:[^\s,]+", name) for name in excepted):
        raise Refused(f"{EXCEPTIONS} of the base: one package URL (pkg:...) on each line")
    differs(base, (GRANT, EXCEPTIONS), "the change counts after its merge")
    for name in excepted:
        summary(f"licence not checked: `{shown(name)}` ({EXCEPTIONS})")
    output(allow=",".join(allow), exceptions=",".join(excepted), base=base)


def used(node: object):
    """Every `uses:` text anywhere in a parsed file."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                yield value
            yield from used(value)
    elif isinstance(node, list):
        for value in node:
            yield from used(value)


def workflows(args: list[str]) -> None:
    import yaml

    out = Path(args[0])
    out.mkdir(parents=True, exist_ok=True)
    base, tracked = trusted(), files("HEAD")
    for name, mode in tracked.items():
        if name.startswith(".github/") and mode != "100644" and mode != "100755":
            raise Refused(f"{shown(name)}: a link or submodule under .github")
    flows = sorted(n for n in tracked if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", n))
    if not flows:
        raise Refused("no workflow under .github/workflows: nothing to check")
    queue = flows + sorted(n for n in tracked if re.fullmatch(r"\.github/(.+/)?action\.ya?ml", n))
    checked: set[str] = set()
    while queue:
        name = queue.pop()
        if name in checked:
            continue
        checked.add(name)
        try:
            data = yaml.safe_load(content("HEAD", name) or b"")
        except (yaml.YAMLError, RecursionError) as error:
            raise Refused(f"{shown(name)}: cannot be read as YAML") from error
        for target in used(data):
            if not target.startswith("./") or re.search(r"\.ya?ml$", target):
                continue
            folder = os.path.normpath(target)
            found = [f"{folder}/{n}" for n in ("action.yml", "action.yaml")]
            found = [n.removeprefix("./") for n in found if n.removeprefix("./") in tracked]
            if not found or any(tracked[n] not in ("100644", "100755") for n in found):
                raise Refused(f"{shown(name)}: uses {shown(target)}, with no action file to check")
            queue += found
    refuse_new(base, ZIZMOR_SKIP, sorted(checked))
    config = next((c for c in (content(base, n) for n in ZIZMOR) if c is not None), None)
    if config is not None:
        summary("zizmor: the configuration of the default branch applies")
    (out / "zizmor.yml").write_bytes(b"rules: {}\n" if config is None else config)
    differs(base, ZIZMOR, "the change counts after its merge")
    for name in ACTIONLINT:
        if name in tracked:
            summary(f"`{name}` is not read: actionlint runs with the shared configuration")
    for name, found in (("files", sorted(checked)), ("workflows", flows)):
        text = "".join(f"{one}\0" for one in found)
        (out / name).write_text(text, encoding="utf-8", errors="surrogateescape")
    print(f"scan_guard: {len(flows)} workflows and {len(checked) - len(flows)} actions")


def hardening(_: list[str]) -> None:
    sys.path.insert(0, str(OWN / "infra/security"))
    import ci_hardening_lint as lint

    docs, errors = lint.gather(Path())
    if not docs or errors:
        raise Refused(f"the hardening lint cannot read the project: {shown(errors)}")
    # osv-coverage asks for the template's security.yml; the gate advisory-scanners runs OSV here.
    found = [one for one in lint.lint(docs) if one.check != "osv-coverage"]
    for one in found:
        print(shown(one.render()))
    if found:
        raise Refused(f"{len(found)} hardening finding(s)")
    print(f"scan_guard: hardening lint, {len(docs)} files, no finding")


def pins(_: list[str]) -> None:
    from pins_refresh import SETTINGS

    base = trusted()
    head, old = files("HEAD"), files(base)
    for name in SETTINGS.values():
        under = f"{name}/"
        there = [any(n == name or n.startswith(under) for n in c) for c in (head, old)]
        if there == [False, True]:
            removed(name)
    locks = any(re.fullmatch(r"tools/requirements/[^/]+\.txt", n) for n in head)
    rows = base if pull_request() and to_default_branch() else ""
    output(base=rows, locks=str(locks).lower())


def config(args: list[str]) -> str:
    out = Path(args[0])
    out.mkdir(parents=True, exist_ok=True)
    base = trusted()
    found = content(base, CONFIG)
    (out / "config.yaml").write_bytes(b"{}\n" if found is None else found)
    differs(base, (CONFIG,), "its exceptions count after their merge")
    head = files("HEAD")
    for name in files(base):
        last = name.rpartition("/")[2]
        if (last in LOCKS or re.fullmatch(r"requirements.*\.txt", last)) and name not in head:
            removed(name)
    return base


def iac(args: list[str]) -> None:
    base = config(args)
    refuse_new(base, CHECKOV_SKIP)
    head, old = files("HEAD"), files(base)
    for name in sorted(old):
        if name.rpartition("/")[2] == "Chart.yaml" and name not in head:
            removed(name)
    root = Path.cwd().resolve()
    for name in sorted(set(head) | set(old)):
        if name != VALUES and not name.endswith(f"/{VALUES}"):
            continue
        path, was = root / name, content(base, name)
        if content("HEAD", name) == was:
            continue
        # Nothing is written or removed through a link of the pull request.
        if path.parent.resolve() != path.parent:
            raise Refused(f"{shown(name)}: its folder is a link")
        path.unlink(missing_ok=True)
        if was is not None and path.parent.is_dir():
            path.write_bytes(was)
        summary(f"`{shown(name)}` differs from the default branch: the render takes the old one")


def verdict(args: list[str]) -> int:
    name, report, code = args[0], Path(args[1]), int(args[2])
    try:
        status = str(json.loads(report.read_text(encoding="utf-8"))["status"])
    except (OSError, ValueError, KeyError, TypeError):
        status = "no report"
    if code == 0 and status != "GREEN":
        code = 3
    meaning = {0: "scanned, nothing found", 1: "findings or a tool error", 127: "no scanner"}
    said = meaning.get(code, "not (completely) scanned")
    summary(f"{shown(name)}: `{shown(status)}`, exit {code}: {said}")
    return code


# kind -> the function and the number of its arguments.
KINDS = {
    "licences": (licences, 0),
    "workflows": (workflows, 1),
    "hardening": (hardening, 0),
    "pins": (pins, 0),
    "config": (config, 1),
    "iac": (iac, 1),
    "verdict": (verdict, 3),
}


def main(argv: list[str]) -> int:
    kind, count = KINDS.get(argv[0] if argv else "", (None, 0))
    if kind is None or len(argv) - 1 != count:
        print(__doc__.partition("\n\nOn a")[0], file=sys.stderr)
        return 2
    try:
        found = kind(argv[1:])
    except Exception as error:  # what cannot be judged is refused
        print(f"scan_guard: {shown(error)}", file=sys.stderr)
        return 1
    return found if kind is verdict else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
