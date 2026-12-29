#!/usr/bin/env python3
"""What the security scans take of a project, so that a pull request cannot silence its own scan.

Usage: scan_guard.py KIND [ARG...], in the project's checkout with its whole history.
  licences          dependency review: the allowed licences (infra/security/grant.yaml, else ours)
                    and the excepted packages (.github/dependency-review-exceptions.txt)
  workflows OUT     the workflows and actions to check, and zizmor's configuration, into OUT;
                    zizmor also reads the Dependabot settings
  any-workflows OUT  the same for reusable-baseline.yml: a project without workflows is no error,
                    every action.yml of the repository is taken but the
                    unused ones under tests/**/fixtures/, a new `shellcheck disable` comment
                    is refused too (in the file and in a parsed `run:`), and the numbers of files
                    are outputs: `checked`, `workflows`, `zizmor`
  hardening LIST    infra/security/ci_hardening_lint.py over LIST, without osv-coverage
  pins              which rows to check, and whether there are Python locks
  config OUT        the scanners' configuration into OUT/config.yaml
  iac OUT           the same, the values of the IaC render (ci/identity.yaml and
                    ci/scan-iac.yaml), and on a pull request the base's tree in OUT/base, for a
                    second scan
  k8s OUT           the configuration, and on a pull request the base's render values and
                    .kubescapeignore
  skips HEAD BASE [SIGNED]
                    refuse a check that Checkov skipped in HEAD's records and not in BASE's; a skip
                    in SIGNED, the list of library_skips.py, is accepted and named
  sarif FILE OUT OUTCOME
                    copy a scanner's SARIF file to OUT, for code scanning, only when its scan was
                    complete; else (a file without a run) write the note `incomplete` beside OUT
  upload FILE       the output `upload`: true for a file that GitHub takes; false with the note
                    `incomplete` beside it, or where code scanning is not enabled
  verdict NAME REPORT CODE   end with a scanner script's verdict: green needs exit 0 and GREEN; for
                    a scan of REPORTED also findings of a scan that finished
                    OSV-Scanner and GuardDog may also skip when neither the commit nor its
                    base tracks a manifest or lockfile

On a pull request every setting is read from the base: from the base commit towards the default
branch, else from the default branch. A comment that skips a check is refused when the base does
not have it (for Checkov an early message: `skips` judges what Checkov itself skipped). An input
that the pull request removes is named. On other events the checkout is the base.

Environment: EVENT_NAME, BASE_SHA, BASE_REF, DEFAULT_BRANCH; GITHUB_OUTPUT, GITHUB_STEP_SUMMARY;
for upload GITHUB_API_URL, GITHUB_REPOSITORY, GITHUB_TOKEN.
Exit codes: 0 done, 1 refused, 2 misuse; `verdict` the scanner's, 3 for an exit 0 without GREEN.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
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
SHELLCHECK_SKIP = r"shellcheck[[:space:]].*disable="
# Actions there are left out of any-workflows while nothing uses them.
FIXTURES = re.compile(r"(tests/(?:.+/)?fixtures)/(?:.+/)?action\.ya?ml")
# SHELLCHECK_SKIP in a `run:` as YAML gives it, which is what actionlint hands to ShellCheck.
SHELLCHECK_DIRECTIVE = re.compile(r"#\s*shellcheck\s.*disable=")
CHECKOV_SKIP = r"(checkov|bridgecrew|cortex):skip|(checkov\.io|bridgecrew\.(cloud|io))/skip"
VALUES = "ci/scan-iac.yaml"
IDENTITY = "ci/identity.yaml"
# What scan-iac.sh gives Checkov to read, chart helpers included.
IAC_FILES = [f":(glob,icase)**/*.{end}" for end in "tf tofu yaml yml json template tpl".split()]
CALLED = re.compile(r"\./\.github/workflows/[^/]+\.ya?ml")
LOCKS = ("uv.lock", "poetry.lock", "pyproject.toml", "package.json", "pnpm-lock.yaml")
LOCKS += ("package-lock.json", "yarn.lock", "go.mod", "Cargo.lock")


# The names of the manifests and lockfiles that pip-audit, OSV-Scanner and GuardDog know, and the
# manifests beside those lockfiles. A name too many only keeps a job red. Not Chart.lock: none of
# them reads it.
DEPENDENCIES = re.compile(
    r"""(requirements.*\.txt | pyproject\.toml | setup\.(py|cfg) | Pipfile(\.lock)?
    | (uv|poetry|pdm)\.lock | pylock.*\.toml
    | package(-lock)?\.json | npm-shrinkwrap\.json | pnpm-lock\.yaml | yarn\.lock | bun\.lockb?
    | deno\.(jsonc?|lock) | composer\.(json|lock) | Gemfile(\.lock)? | gems\.(rb|locked)
    | Cargo\.(toml|lock) | go\.mod | conanfile\.(txt|py) | conan\.lock | mix\.(exs|lock)
    | pom\.xml | build\.gradle(\.kts)? | .*gradle\.lockfile | verification-metadata\.xml
    | pubspec\.(yaml|lock) | renv\.lock | packages\.(config|lock\.json) | .*\.(cs|fs|vb)proj
    | .*\.deps\.json | .*\.cabal | cabal\.project\.freeze | stack\.yaml(\.lock)?
    | Package\.(swift|resolved) | Podfile(\.lock)? | bom\.(json|xml) | .*\.(cdx|spdx)(\..*)?)""",
    re.IGNORECASE | re.VERBOSE,
)
# The advisory scanners that end SKIPPED with nothing to read. pip-audit decides for itself.
SKIPPING = ("osv-scanner", "guarddog")

# Scans whose findings are only reported: ZAP says nothing about what is new.
REPORTED = ("dast",)

# GitHub's answer to a repository without code scanning (a private one without code security).
NOT_ENABLED = re.compile(
    r"(Advanced Security|Code Security) must be enabled for this repository"
    r"|Code scanning is not enabled for this repository"
)


class Refused(Exception):
    pass


def shown(value: object) -> str:
    """Text of the project, safe for a log line and the summary."""
    text = " ".join(str(value).replace("\0", ": ").split()).replace("`", "'")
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


def matching(commit: str, pattern: str, spec: list[str]) -> Counter:
    """(file, line) of each line of the commit that matches, whatever git takes the file for."""
    argv = ["grep", "-z", "-a", "-i", "-E", "--full-name", "-e", pattern, commit, "--", *spec]
    found: Counter = Counter()
    for line in git(*argv, codes=(0, 1)).split(b"\n"):
        if b"\0" in line:
            name, _, text = line.partition(b"\0")
            name = name.decode("utf-8", "surrogateescape").removeprefix(f"{commit}:")
            found[name, text.decode("utf-8", "replace").strip()] += 1
    return found


def refuse_new(base: str, pattern: str, spec: list[str]) -> None:
    head = matching("HEAD", pattern, spec)
    old = matching(base, pattern, spec) if pull_request() else Counter()
    if not pull_request():
        for name in sorted({name for name, _ in head}):
            summary(f"not checked in full: `{shown(name)}` holds a comment that skips a check")
        return
    if new := sorted(head - old):
        raise Refused(
            "a pull request cannot add a comment that skips a check; merge it to the default "
            f"branch first: {', '.join(sorted({shown(name) for name, _ in new}))}"
        )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """The token goes to GitHub's API only."""

    def redirect_request(self, *args):
        return None


def fetch(path: str, accept: str) -> object:
    """GitHub's answer about this repository."""
    base, repository = os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"]
    headers = {"Accept": accept, "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"}
    request = urllib.request.Request(f"{base}/repos/{repository}{path}", headers=headers)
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


def zizmor_config(raw: bytes, tagged: set[str]) -> bytes:
    """zizmor wants commits: allow a tag for the shared workflows that a job calls by a final tag.
    The other two checks judge the tag itself. A policy of the project for the same path stays; a
    configuration that is not the expected mappings stays as it is, for zizmor to judge."""
    import yaml

    if not tagged:
        return raw
    try:
        data = yaml.safe_load(raw)
        policies = data
        for key in ("rules", "unpinned-uses", "config", "policies"):
            policies = policies.setdefault(key, {})
        for path in sorted(tagged):
            policies.setdefault(path, "ref-pin")
    except (yaml.YAMLError, AttributeError, TypeError):
        return raw
    return yaml.safe_dump(data).encode()


def run_texts(node: object):
    """Every `run:` text anywhere in a parsed file."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "run" and isinstance(value, str):
                yield value
            yield from run_texts(value)
    elif isinstance(node, list):
        for value in node:
            yield from run_texts(value)


def directives(commit: str, names: set[str], strict: bool = False) -> Counter:
    """(file, line) of each ShellCheck directive in the parsed `run:` texts of the commit.
    strict: a file that cannot be read is refused, else it gives no line."""
    import yaml

    found: Counter = Counter()
    for name in names:
        try:
            data = yaml.safe_load(content(commit, name) or b"")
        except (yaml.YAMLError, RecursionError) as error:
            if strict:
                raise Refused(f"{shown(name)}: cannot be read as YAML") from error
            continue  # of the base: what cannot be read excuses nothing
        for script in run_texts(data):
            for line in script.split("\n"):
                if SHELLCHECK_DIRECTIVE.search(line):
                    found[name, line.strip()] += 1
    return found


def any_workflows(args: list[str]) -> None:
    workflows(args, baseline=True)


def workflows(args: list[str], baseline: bool = False) -> None:
    import yaml

    sys.path.insert(0, str(OWN / "infra/security"))
    from ci_hardening_lint import shared_tag_call

    tagged: set[str] = set()
    out = Path(args[0])
    out.mkdir(parents=True, exist_ok=True)
    base, tracked = trusted(), files("HEAD")
    for name, mode in tracked.items():
        if name.startswith(".github/") and mode != "100644" and mode != "100755":
            raise Refused(f"{shown(name)}: a link or submodule under .github")
    flows = sorted(n for n in tracked if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", n))
    if not flows and not baseline:
        raise Refused("no workflow under .github/workflows: nothing to check")
    where = r"(.+/)?" if baseline else r"\.github/(.+/)?"
    queue = flows + sorted(n for n in tracked if re.fullmatch(where + r"action\.ya?ml", n))
    for name in queue:
        if tracked[name] not in ("100644", "100755"):
            raise Refused(f"{shown(name)}: a link or submodule, not a file to check")
    unused = {name for name in queue if baseline and FIXTURES.fullmatch(name)}
    queue = [name for name in queue if name not in unused]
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
        # Only a job's call of a workflow is no action: a step's folder may be named x.yml.
        jobs = data.get("jobs") if name in flows and isinstance(data, dict) else None
        for job in jobs.values() if isinstance(jobs, dict) else ():
            if isinstance(job, dict) and CALLED.fullmatch(str(job.get("uses"))):
                del job["uses"]
            elif isinstance(job, dict) and shared_tag_call(job.get("uses")):
                tagged.add(job["uses"].partition("@")[0])
        for target in used(data):
            if not target.startswith("./"):
                continue
            folder = os.path.normpath(target)
            found = [f"{folder}/{n}" for n in ("action.yml", "action.yaml")]
            found = [n.removeprefix("./") for n in found if n.removeprefix("./") in tracked]
            if not found or any(tracked[n] not in ("100644", "100755") for n in found):
                raise Refused(f"{shown(name)}: uses {shown(target)}, with no action file to check")
            queue += found
    # What a `uses:` reached was checked after all.
    if unused := unused - checked:
        folders = sorted({FIXTURES.fullmatch(name)[1] for name in unused})
        named = ", ".join(f"`{shown(folder)}`" for folder in folders)
        summary(
            f"workflow lint: left out {len(unused)} action file(s) that nothing uses, in {named}"
        )
    dependabot = [n for n in (".github/dependabot.yml", ".github/dependabot.yaml") if n in tracked]
    zizmor = sorted([*checked, *dependabot])
    # An empty list of paths would make git grep read everything.
    if zizmor:
        refuse_new(base, ZIZMOR_SKIP, [f":(literal){name}" for name in zizmor])
    # actionlint hands the run scripts to shellcheck, which takes such a comment.
    if baseline and checked:
        refuse_new(base, SHELLCHECK_SKIP, [f":(literal){name}" for name in sorted(checked)])
        if pull_request():
            new = directives("HEAD", checked, strict=True) - directives(base, checked)
            if new:
                names = ", ".join(sorted({shown(name) for name, _ in new}))
                raise Refused(f"a pull request cannot add a comment that skips a check: {names}")
    config = next((c for c in (content(base, n) for n in ZIZMOR) if c is not None), None)
    if config is not None:
        summary("zizmor: the configuration of the default branch applies")
    config = b"rules: {}\n" if config is None else config
    (out / "zizmor.yml").write_bytes(zizmor_config(config, tagged))
    differs(base, ZIZMOR, "the change counts after its merge")
    for name in ACTIONLINT:
        if name in tracked:
            summary(f"`{name}` is not read: actionlint runs with the shared configuration")
    lists = {"files": sorted(checked), "workflows": flows, "zizmor-files": zizmor}
    for name, found in lists.items():
        text = "".join(f"{one}\0" for one in found)
        (out / name).write_text(text, encoding="utf-8", errors="surrogateescape")
    if baseline:
        output(checked=str(len(checked)), workflows=str(len(flows)), zizmor=str(len(zizmor)))
        if not checked:
            summary("workflow lint: no workflow or action in this repository")
    print(f"scan_guard: {len(flows)} workflows and {len(checked) - len(flows)} actions")


def hardening(args: list[str]) -> None:
    sys.path.insert(0, str(OWN / "infra/security"))
    import ci_hardening_lint as lint

    listed = Path(args[0]).read_text(encoding="utf-8", errors="surrogateescape")
    docs, errors = lint.gather(Path(), [Path(name) for name in listed.split("\0") if name])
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
    refuse_new(base, CHECKOV_SKIP, IAC_FILES)
    tree = Path(args[0]).resolve() / "base"
    shutil.rmtree(tree, ignore_errors=True)
    if pull_request():
        git("clone", "--quiet", "--shared", "--no-checkout", str(Path.cwd()), str(tree))
        git("-C", str(tree), "checkout", "--quiet", "--detach", base)
    head, old = files("HEAD"), files(base)
    for name in sorted(old):
        if is_chart(name) and name not in head:
            removed(name)
    render_values(base, head, old)


def is_chart(name: str) -> bool:
    return name.rpartition("/")[2] == "Chart.yaml"


def render_values(base: str, head: dict[str, str], old: dict[str, str]) -> None:
    """A chart is rendered for a scan with the base's values: they can switch a template off.

    A chart that the change adds may need its placeholders to render at all: its own identity file
    is taken, and named. Not when a chart of the base is gone: that one may have moved here. A new
    parent of a chart of the base is refused: that chart would render with the parent's values."""
    charts = {name.removesuffix("Chart.yaml") for name in old if is_chart(name)}
    moved = any(f"{chart}Chart.yaml" not in head for chart in charts)
    for name in sorted(head):
        below = f"{name.removesuffix('Chart.yaml')}charts/"
        taken = sorted(chart for chart in charts if chart.startswith(below))
        if is_chart(name) and name not in old and taken:
            raise Refused(
                f"{shown(name)}: a new chart above {shown(taken[0] + 'Chart.yaml')}, a chart of the"
                " default branch, which would render with the new one's values. Put it elsewhere"
            )
    wanted = set()
    for name in set(head) | set(old):
        for values in (VALUES, IDENTITY):
            if name != values and not name.endswith(f"/{values}"):
                continue
            chart = f"{name.removesuffix(values)}Chart.yaml"
            if values == IDENTITY and chart in head and chart not in old and not moved:
                print(f"::warning title=New chart::{shown(name)}: the scans render with it")
                summary(f"`{shown(name)}` belongs to a new chart: the render takes it")
            else:
                wanted.add(name)
    of_base(base, wanted, "the render takes the old one")


def of_base(base: str, names: set[str], what: str) -> None:
    """Put the base's content, or nothing, in the place of each file that the change writes."""
    root = Path.cwd().resolve()
    for name in sorted(names):
        path, was = root / name, content(base, name)
        if content("HEAD", name) == was:
            continue
        # Nothing is written or removed through a link of the pull request.
        if path.parent.resolve() != path.parent:
            raise Refused(f"{shown(name)}: its folder is a link")
        path.unlink(missing_ok=True)
        if was is not None and path.parent.is_dir():
            path.write_bytes(was)
        summary(f"`{shown(name)}` differs from the default branch: {what}")


def k8s(args: list[str]) -> None:
    base = config(args)
    head, old = files("HEAD"), files(base)
    for name in sorted(old):
        if is_chart(name) and name not in head:
            removed(name)
    render_values(base, head, old)
    ignore = {".kubescapeignore"} & (set(head) | set(old))
    of_base(base, ignore, "Kubescape takes the old one")


def records(folder: Path) -> tuple[Counter, set[tuple[str, str]] | None]:
    """(check, file, resource) of each check that Checkov says it skipped, and the (file, resource)
    of each object it read: None when one may be missing (not all read, or no passed checks)."""
    listed = folder / "charts"
    charts = listed.read_text(encoding="utf-8").split("\0") if listed.is_file() else []
    found: Counter = Counter()
    objects: set[tuple[str, str]] = set()
    whole = status_of(folder / "report.json") in ("GREEN", "RED")
    whole = whole and not unscanned(folder / "report.json")
    for name in ("checkov.json", "checkov-charts.json"):
        if not (folder / name).is_file():
            whole = whole and name == "checkov-charts.json" and not any(charts)
            continue
        data = json.loads((folder / name).read_text(encoding="utf-8"))
        for block in data if isinstance(data, list) else [data]:
            results = block.get("results", {})
            whole = whole and (not results or "passed_checks" in results)
            for kind in ("passed_checks", "failed_checks", "skipped_checks"):
                for one in results.get(kind, []):
                    file = re.sub(r"^(\./|/)+", "", one["file_path"])
                    if name == "checkov-charts.json":
                        # The render's folders are numbers, which a new chart moves. No path of
                        # the project holds a NUL, so none reads like a file of a chart.
                        number, _, rest = file.partition("/")
                        file = f"{charts[int(number)]}\0{rest}"
                    objects.add((file, one["resource"]))
                    if kind == "skipped_checks":
                        found[one["check_id"], file, one["resource"]] += 1
    return found, objects if whole else None


def new_skips(head: Path, base: Path) -> Counter:
    """The new skips, less those of an object that moved to another file, as into a library chart
    that renders all from one: it is gone from its old file, and its new file did not have it.
    Objects are told apart by name only, so each one that left its file must have had the skip."""
    (now, here), (before, there) = records(head), records(base)
    new, gone = now - before, before - now
    if here is None or there is None:
        return new
    left = Counter()
    for (check, file, resource), count in gone.items():
        if (file, resource) not in here:
            left[check, resource] += count
    for file, resource in there - here:
        for check in {check for check, one in left if one == resource}:
            if not before[check, file, resource]:
                left[check, resource] = 0
    for check, file, resource in sorted(new):
        if (file, resource) not in there:
            kept = min(new[check, file, resource], left[check, resource])
            new[check, file, resource] -= kept
            left[check, resource] -= kept
    return +new


def less_signed(new: Counter, every: Counter, signed: list[list]) -> Counter:
    """The new skips, less those that a signed chart library made in the same chart. `every` skip
    of the head counts, one of the base too: with one more than the library made, another object
    has the name of the library's, and none is accepted."""
    made = Counter({(chart, check, name): count for chart, check, name, count in signed})
    there: Counter = Counter()
    for (check, file, resource), count in every.items():
        there[file.partition("\0")[0], check, resource] += count
    for check, file, resource in sorted(new):
        chart, of_chart, _ = file.partition("\0")
        if of_chart and there[chart, check, resource] <= made[chart, check, resource]:
            new[check, file, resource] = 0
            print(f"accepted: {check} of {shown(resource)}: written in a signed chart library")
    return +new


def skips(args: list[str]) -> None:
    head, base = Path(args[0]), Path(args[1])
    if not (head / "checkov.json").is_file():
        raise Refused("Checkov left no records: what it skipped cannot be judged")
    found = new_skips(head, base)
    if len(args) > 2 and Path(args[2]).is_file():
        signed = json.loads(Path(args[2]).read_text(encoding="utf-8"))
        found = less_signed(found, records(head)[0], signed)
    new = sorted(found)
    for check, file, resource in new:
        summary(f"new skip: `{shown(check)}` of `{shown(resource)}` in `{shown(file)}`")
    if new:
        raise Refused(
            "a pull request cannot make Checkov skip a check that it does not skip on the base; "
            "merge it to the default branch first (the summary names each)"
        )


def status_of(report: Path) -> str:
    """The status of a scanner script's report."""
    try:
        return str(json.loads(report.read_text(encoding="utf-8"))["status"])
    except (OSError, ValueError, KeyError, TypeError):
        return "no report"


def unscanned(report: Path) -> int:
    """How many items a scanner's report says it did not scan; the list itself may be cut."""
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
        return int(data.get("unscanned_count") or len(data.get("unscanned") or []))
    except (OSError, ValueError, AttributeError, TypeError):
        return 0


def sarif(args: list[str]) -> None:
    source, target, outcome = Path(args[0]), Path(args[1]), args[2]
    runs = json.loads(source.read_text(encoding="utf-8"))["runs"] if source.is_file() else []
    if not isinstance(runs, list):
        raise Refused(f"{shown(source.name)}: `runs` is no list")
    target.parent.mkdir(parents=True, exist_ok=True)
    if runs:
        shutil.copyfile(source, target)
        return
    if outcome == "success":
        raise Refused(f"the scan is green and left no findings file: {shown(source.name)}")
    (target.parent / "incomplete").write_text("", encoding="utf-8")
    summary(f"{shown(source.name)}: no upload to code scanning: the scan was not complete")


def code_scanning() -> bool:
    """Whether GitHub takes findings. Only its own answer that it does not leaves an upload out."""
    try:
        fetch("/code-scanning/alerts?per_page=1", "application/vnd.github+json")
    except urllib.error.HTTPError as error:
        try:
            message = str(json.load(error)["message"])
        except (ValueError, KeyError, TypeError):
            message = ""
        if error.code == 404 and message == "no analysis found":
            return True
        if error.code == 403 and NOT_ENABLED.search(message):
            return False
        raise Refused(f"code scanning answered {error.code}: {shown(message)}") from error
    return True


def upload(args: list[str]) -> None:
    file = Path(args[0])
    if not file.is_file():
        if not (file.parent / "incomplete").is_file():
            raise Refused(f"the scan left no findings file: {shown(file.name)}")
        summary(f"{shown(file.name)}: no upload to code scanning, there is no complete scan")
        output(upload="false")
        return
    enabled = code_scanning()
    if not enabled:
        line = "code scanning is not enabled for this repository: the findings stay in the artifact"
        print(f"::warning title={shown(file.name)}::{line}")
        summary(f"{shown(file.name)}: {line}")
    output(upload=str(enabled).lower())


def without_dependencies() -> bool:
    """Whether neither the commit under test nor its base tracks anything that the scanners could
    have read. A submodule's files are not listed, so it counts as something."""
    commits = ["HEAD", trusted()]
    if pull_request():
        commits.append(commit_of(os.environ.get("BASE_SHA", "")))
    return not any(
        mode == "160000" or DEPENDENCIES.fullmatch(name.rpartition("/")[2])
        for commit in commits
        for name, mode in files(commit).items()
    )


def verdict(args: list[str]) -> int:
    name, report, code = args[0], Path(args[1]), int(args[2])
    status = status_of(report)
    # A project with neither chart nor manifest has nothing for Kubescape: that gate part is off.
    if name == "kubescape" and status == "SKIPPED" and code == 3:
        if json.loads(report.read_text(encoding="utf-8")).get("nothing") is True:
            summary(
                "kubescape: off: nothing to scan, no chart and no manifest; an empty run is "
                "uploaded, which closes this category's old alerts"
            )
            return 0
    if name in SKIPPING and status == "SKIPPED" and code == 3 and not unscanned(report):
        if without_dependencies():
            line = "nothing to scan: this repository tracks no dependency manifest or lockfile"
            print(f"::notice title={name}::{line}")
            summary(f"{name}: {line}")
            if name == "osv-scanner":  # a complete run without findings, as pip-audit's
                scan = {"tool": {"driver": {"name": name, "rules": []}}, "results": []}
                text = json.dumps({"version": "2.1.0", "runs": [scan]})
                (report.parent / "osv.sarif").write_text(text, encoding="utf-8")
            return 0
    if name in REPORTED and status == "RED" and code in (0, 1):
        line = "findings, which are only reported; the artifact holds them"
        print(f"::warning title={shown(name)}::{line}")
        summary(f"{shown(name)}: `RED`: {line}")
        return 0
    if code == 0 and status != "GREEN":
        code = 3
    if count := unscanned(report):
        line = f"{count} item(s) not scanned; the artifact holds the report"
        print(f"::warning title={shown(name)}::{line}")
        summary(f"{shown(name)}: {line}")
    meaning = {0: "scanned, nothing found", 1: "findings or a tool error", 127: "no scanner"}
    said = meaning.get(code, "not (completely) scanned")
    summary(f"{shown(name)}: `{shown(status)}`, exit {code}: {said}")
    return code


# kind -> the function and how many arguments it takes.
KINDS = {
    "licences": (licences, 0),
    "workflows": (workflows, 1),
    "any-workflows": (any_workflows, 1),
    "hardening": (hardening, 1),
    "pins": (pins, 0),
    "config": (config, 1),
    "iac": (iac, 1),
    "k8s": (k8s, 1),
    "skips": (skips, 2, 3),
    "sarif": (sarif, 3),
    "upload": (upload, 1),
    "verdict": (verdict, 3),
}


def main(argv: list[str]) -> int:
    kind, *counts = KINDS.get(argv[0] if argv else "", (None,))
    if kind is None or len(argv) - 1 not in counts:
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
