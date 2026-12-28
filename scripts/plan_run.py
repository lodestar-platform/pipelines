#!/usr/bin/env python3
"""The planning job: the gate plan and the changed parts of the project in the current folder.

Usage: plan_run.py, with
  EVENT_NAME       pull_request; push, schedule and workflow_dispatch plan for main
  REF              github.ref of those three: the default branch, or a tag of a commit that is on it
  MERGED           whether the pull request is merged; only `false` is planned
  BASE_SHA         the pull request's base commit (fetched from origin when it is not here)
  BASE_REF         the pull request's base branch
  DEFAULT_BRANCH   the repository's default branch

  FRONTEND_DIRECTORY, ASTRO_DIRECTORY, DOCS_DIRECTORY, CHART_DIRECTORY, POLICY_DIRECTORY
                   the folders of those parts (default: parts.py); another one must be there
  CHARTS_FOLDER    the folder of several charts, instead of CHART_DIRECTORY (`.` is the root)
  BATS_DIRECTORIES the folders of bats files (default: parts.py); a .bats file elsewhere is refused
  OPENAPI_FILE     the committed OpenAPI file (default: parts.py)

Writes `plan` (the JSON of gate_planner.py, with `parts`: each part of parts.py, and `site` for the
docs site's folder, as run, unchanged, absent or removed; `openapi_base`, the OpenAPI file's
path as the base's callers passed it; and `release-caller`, whether a workflow of the project
calls reusable-build-sign-attest.yml) and `changes` (`{"<name>": true|false}` for each name of
.github/changes.yml) to GITHUB_OUTPUT, and the plan to GITHUB_STEP_SUMMARY. A
gate is switched off here only for what this job sees itself: the parts and alembic.ini. A project
with a manifest outside its parts, or without a part that its project.yaml declares, is refused.
docs/gates.md says the rules.

Exit codes: 0 done, 2 refused: nothing is written to GITHUB_OUTPUT.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import parts as project_parts
import yaml
from gate_planner import MODES, PROFILES, clean, load_gates, read_yaml, stricter_settings
from sast import LANGUAGES, OTHERS

OWN = Path(__file__).resolve().parents[1]
PROJECT = "project.yaml"
OVERRIDES = ".github/gate-overrides.yaml"
FILTERS = ".github/changes.yml"
WORKFLOWS = ".github/workflows"
CALLER = re.compile(r"(^|/)\.github/workflows/reusable-ci\.yml(@|$)")
# The release of the images is pipelines' own; GitHub reads the owner and the name in any case.
RELEASER = re.compile(
    r"(?i:lodestar-platform/pipelines)/\.github/workflows/reusable-build-sign-attest\.yml@.+"
)
DATABASE = "alembic.ini"
# What says that there is something to build, wherever it lies: these files, and any source file.
BUILD_FILES = (
    *project_parts.MANIFESTS,
    *"go.mod Cargo.toml pom.xml build.gradle build.gradle.kts Gemfile composer.json".split(),
)
SOURCE_ENDS = (".csproj", *OTHERS, *(end for ends in LANGUAGES.values() for end in ends))
# The events a run is planned for.
EVENTS = ("pull_request", "push", "schedule", "workflow_dispatch")


class Refused(Exception):
    """The run cannot be planned."""


def command(*argv: str, stdin: str | None = None) -> str:
    done = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, text=True, check=False)
    if done.returncode != 0:
        raise Refused(f"{Path(argv[0]).name} {argv[1]} failed with {done.returncode}")
    return done.stdout


def entry(commit: str, name: str) -> str:
    """The mode of the path in the commit, "" when it is not there."""
    return command("git", "ls-tree", commit, "--", name).partition(" ")[0]


def fetched(sha: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise Refused("BASE_SHA is not a full commit")
    here = ["git", "cat-file", "-e", f"{sha}^{{commit}}"]
    if subprocess.run(here, capture_output=True, check=False).returncode != 0:
        retry = str(OWN / "scripts/ci/retry.sh")
        command(
            "bash", retry, "3", "5", "60", "git", "fetch", "--no-tags", "--quiet", "origin", sha
        )
        command(*here)
    return sha


def default_tip(default: str) -> str:
    """The newest commit of the default branch, from the checkout (which holds every branch)."""
    if not default:
        raise Refused("DEFAULT_BRANCH is empty")
    ref = f"refs/remotes/origin/{default}^{{commit}}"
    return command("git", "rev-parse", "--verify", "--quiet", "--end-of-options", ref).strip()


def on_default_branch(ref: str, default: str) -> None:
    """Refuse any other ref: the result would count for a pull request's commit too."""
    if default and ref == f"refs/heads/{default}":
        return
    if not ref.startswith("refs/tags/"):
        raise Refused(f"{ref!r} is neither the default branch nor a tag")
    there = ["git", "merge-base", "--is-ancestor", "HEAD", default_tip(default)]
    if subprocess.run(there, check=False).returncode != 0:
        raise Refused(f"the commit of {ref!r} is not on the default branch")


def both(one: dict, two: dict) -> dict:
    """The stricter of two plans, gate by gate."""
    gates = {}
    for gate, mine in one["gates"].items():
        other = two["gates"][gate]
        weaker = MODES.index(mine["mode"]) < MODES.index(other["mode"])
        reason = f"from the default branch: {other['reason']}"
        gates[gate] = {**other, "reason": reason} if weaker else mine
    more = [item for item in two["overrides"] if item not in one["overrides"]]
    return {
        **one,
        "profile": max(one["profile"], two["profile"], key=PROFILES.index),
        "gates": gates,
        "settings": stricter_settings(one["settings"], two["settings"]),
        "overrides": one["overrides"] + more,
        "notes": one["notes"] + [note for note in two["notes"] if note not in one["notes"]],
    }


def base_file(commit: str, name: str, folder: Path, absent: str | None, broken: str) -> Path | None:
    """The base's copy of a file. A link or an empty file counts as broken, never as absent."""
    mode, text = entry(commit, name), absent
    if mode:
        try:
            blob = (
                command("git", "cat-file", "blob", f"{commit}:{name}") if mode[:3] == "100" else ""
            )
        except UnicodeDecodeError:
            blob = ""
        text = blob or broken
    if text is None:
        return None
    path = folder / Path(name).name
    path.write_text(text, encoding="utf-8")
    return path


def head_file(name: str) -> str:
    """A file of the checkout that is no link and lies behind none."""
    path = Path.cwd().resolve() / name
    if path.resolve() != path or not path.is_file():
        raise Refused(f"{name}: not a regular file of the project")
    return name


def changed_parts(base: str | None, filtered: bool) -> dict[str, bool]:
    """The answers of changes.sh; no name at all when neither side has a filter file."""
    if not (entry("HEAD", FILTERS) or (base and entry(base, FILTERS))):
        return {}
    compare = [base, "HEAD"] if base and filtered else ["--all"]
    out = command("bash", str(OWN / "scripts/ci/changes.sh"), *compare)
    return {name: value == "true" for name, _, value in (li.partition("=") for li in out.split())}


def tracked(commit: str, *under: str, what: str | None = "--name-only") -> list[str]:
    """One record for each file of the commit, whatever bytes its name has."""
    argv = ["git", "ls-tree", "-r", "-z", *([what] if what else []), commit, "--", *under]
    done = subprocess.run(argv, stdout=subprocess.PIPE, check=False)
    if done.returncode != 0:
        raise Refused(f"git ls-tree failed with {done.returncode}")
    return [name.decode("utf-8", "surrogateescape") for name in done.stdout.split(b"\0") if name]


def nothing_at(commit: str, path: str) -> bool:
    """No file, link or submodule at the path, nor in the place of a folder above it."""
    names = path.split("/")
    for end in range(1, len(names) + 1):
        mode = entry(commit, "/".join(names[:end]))
        if not mode:
            return True
        if mode != "040000":
            return False
    return False


def untouched(base: str, paths: list[str]) -> bool:
    argv = ["git", "diff", "--quiet", "--no-renames", "--ignore-submodules=none", base, "HEAD"]
    done = subprocess.run([*argv, "--", *paths], check=False)
    if done.returncode > 1:
        raise Refused(f"git diff failed with {done.returncode}")
    return done.returncode == 0


def passed_to_ci(commit: str, setting: str, default: str, none: str | None = None) -> set[str]:
    """What the commit's callers of reusable-ci pass for a setting; the default where one passes
    nothing, `none` (else the default) where there is no caller."""
    found = set()
    for name in tracked(commit, WORKFLOWS):
        try:
            jobs = yaml.safe_load(command("git", "cat-file", "blob", f"{commit}:{name}"))["jobs"]
            for job in jobs.values():
                if CALLER.search(str(job.get("uses", ""))):
                    found.add(str((job.get("with") or {}).get(setting, default)))
        except (yaml.YAMLError, UnicodeError, AttributeError, KeyError, TypeError):
            continue
    return found or {default if none is None else none}


def release_caller(commit: str) -> bool:
    """Whether a job of a workflow of the commit calls the release of the images."""
    for name in tracked(commit, WORKFLOWS):
        if not re.fullmatch(rf"{re.escape(WORKFLOWS)}/[^/]+\.ya?ml", name):
            continue
        try:
            jobs = yaml.safe_load(command("git", "cat-file", "blob", f"{commit}:{name}"))["jobs"]
            if any(RELEASER.fullmatch(str(job.get("uses", ""))) for job in jobs.values()):
                return True
        except (yaml.YAMLError, UnicodeError, AttributeError, KeyError, TypeError):
            continue
    return False


def builds(commits: list[str]) -> bool:
    """Whether a commit has something to build or releases images, whatever the parts say."""
    for commit in commits:
        for name in tracked(commit):
            last = name.rpartition("/")[2]
            if last in BUILD_FILES or last.lower().endswith(SOURCE_ENDS):
                return True
        if release_caller(commit):
            return True
    return False


def openapi_of(bases: list[str]) -> tuple[str, str]:
    """The committed OpenAPI file of the checkout and of the base."""
    variable, default = project_parts.OPENAPI
    head = project_parts.folder(os.environ.get(variable) or default, variable)
    found = set()
    for base in bases[:1]:
        found = passed_to_ci(base, "openapi-file", default, head)
    old = head if head in found or not found else sorted(found)[0]
    return head, project_parts.folder(old, f"{variable} of the base")


def dockerfile(name: str) -> bool:
    """A name that scripts/ci/hadolint.sh lints."""
    last = name.rpartition("/")[2]
    named = last.startswith(("Dockerfile", "Containerfile"))
    named = named or last.endswith((".Dockerfile", ".dockerfile"))
    return named and not last.endswith((".md", ".markdown", ".txt", ".rst", ".adoc"))


def contexts(commit: str) -> list[str]:
    """The build contexts of the commit's image manifest; `.` when it cannot be read."""
    name = project_parts.IMAGE_MANIFEST
    if not entry(commit, name):
        return []
    try:
        images = yaml.safe_load(command("git", "cat-file", "blob", f"{commit}:{name}"))["images"]
        found = [os.path.normpath(str(image.get("context", "."))) for image in images]
    except (Refused, yaml.YAMLError, UnicodeError, AttributeError, KeyError, TypeError):
        return ["."]
    # The top folder alone says nothing: the known inputs of the images cover it.
    return [f":(literal){one}" for one in found if one != "." and not one.startswith(("..", "/"))]


def listed(data: object, key: str) -> list[str]:
    """A list of folders in a project.yaml; [] when the key is not there."""
    value = data.get(key) if isinstance(data, dict) else None
    if value is None:
        return []
    if key == "docs_site":
        value = [value]
    try:
        if not isinstance(value, list) or not all(isinstance(name, str) for name in value):
            raise ValueError(f"{key}: a list of folders")
        # `.` stands for the manifests at the top itself.
        top = key == "manifest_folders"
        return [n if top and n == "." else project_parts.folder(n, key) for n in value]
    except ValueError as error:
        raise Refused(f"{PROJECT}: {error}") from error


def base_project(commit: str, folder: Path) -> object:
    """The base's project.yaml; {} when it is absent or cannot be read."""
    path = base_file(commit, PROJECT, folder, None, "- unreadable\n")
    try:
        return read_yaml(path) if path else {}
    except Exception:  # the base's fault is not this change's
        return {}


def base_listed(commit: str, folder: Path) -> list[str]:
    """The base's manifest_folders; a file that cannot be read lists nothing."""
    try:
        return listed(base_project(commit, folder), "manifest_folders")
    except Exception:  # nothing is allowed by a broken list
        return []


def bats_folders() -> list[str]:
    variable, default = project_parts.BATS
    value = os.environ.get(variable) or default
    return [project_parts.folder(one, variable) for one in value.split(" ")]


def charts_folder() -> str | None:
    """The prefix of CHARTS_FOLDER; None for a project with the one chart of CHART_DIRECTORY."""
    value = os.environ.get("CHARTS_FOLDER")
    if not value:
        return None
    variable, default = project_parts.FOLDERS["chart"]
    if (os.environ.get(variable) or default) != default:
        raise Refused("set chart-directory or charts-folder, not both")
    return project_parts.charts_prefix(value)


def stray(name: str, own: dict[str, str], charts: list[str]) -> tuple[str, str] | None:
    """What a file says where no part looks, and the setting that names its folder; else None."""
    above, _, last = name.rpartition("/")
    if last in project_parts.MANIFESTS:
        frontends = [own[part] for part in ("frontend", "frontend-astro", "docs")]
        known = {"pyproject.toml", *(f"{f}/package.json" for f in frontends)}
        if name in known:
            return None
        return (
            "a manifest outside the project's parts",
            "frontend-directory, astro-directory or docs-directory",
        )
    if last == "Chart.yaml" and not name.startswith(tuple(f"{chart}/" for chart in charts)):
        setting = "charts-folder" if charts_folder() is not None else "chart-directory"
        return "a chart outside the chart folder", setting
    if last.endswith(".bats") and above not in bats_folders():
        return "a bats file that no job runs", "bats-directories"
    if last == "kyverno-test.yaml" and not name.startswith(f"{own['policies']}/"):
        return "a policy test outside the policy folder", "policy-directory"
    return None


def check_manifests(own: dict[str, str], allowed: list[str]) -> None:
    """Only what a part looks at may be anywhere unlisted; a submodule hides what it holds."""
    prefix = charts_folder()
    charts = [own["chart"]]
    if prefix is not None:
        charts = project_parts.direct_charts(tracked("HEAD"), prefix)
    # Not --format: its %(path) quotes an unusual name, and a quoted manifest goes unseen.
    for record in tracked("HEAD", what=None):
        about, _, name = record.partition("\t")
        mode = about.partition(" ")[0]
        above = name.rpartition("/")[0]
        submodule = mode == "160000"
        found = ("a submodule", "a part's setting") if submodule else stray(name, own, charts)
        if not found:
            continue
        if any(name == f or name.startswith(f"{f}/") for f in allowed):
            continue
        # `.` is the files at the top, and a submodule is a folder.
        if not submodule and not above and "." in allowed:
            continue
        what, setting = found
        if submodule:
            setting = "frontend-directory, astro-directory or docs-directory"
        raise Refused(
            f"{name}: {what}. Name its folder with {setting}, or list it in manifest_folders of "
            f"{PROJECT} on the default branch"
        )


def settings_of(folder: Path, bases: list[str]) -> tuple[dict[str, str], set[str], set[str]]:
    """The parts' folders, those whose setting differs from a base, and the declared folders.

    Refuses a manifest outside the parts and a declared folder that is nowhere.
    """
    own, changed = {}, set()
    bats_folders()  # a wrong value is refused even when the project has no bats file yet
    for part, (variable, default) in project_parts.FOLDERS.items():
        own[part] = project_parts.folder(os.environ.get(variable) or default, variable)
        setting = variable.lower().replace("_", "-")
        if any(passed_to_ci(base, setting, default) != {own[part]} for base in bases):
            changed.add(part)
        # A wrong name must not switch a part off.
        if own[part] != default and not any(entry(c, own[part]) for c in ["HEAD", *bases]):
            raise Refused(f"{variable}: {own[part]!r} is not in the project")
    value = os.environ.get("CHARTS_FOLDER", "")
    if any(passed_to_ci(base, "charts-folder", "") != {value} for base in bases):
        changed.add("chart")
    head = read_yaml(Path(head_file(PROJECT)))
    declared = {
        name for key in ("frontends", "docs_site", "dockerfiles") for name in listed(head, key)
    }
    for name in sorted(declared):
        if not any(entry(c, name) for c in ["HEAD", *bases]):
            raise Refused(f"{PROJECT} declares {name!r}, which is not in the project")
    allowed = listed(head, "manifest_folders")
    if bases:
        lists = [base_listed(base, folder) for base in bases]
        allowed = [name for name in lists[0] if all(name in other for other in lists)]
    check_manifests(own, allowed)
    return own, changed, declared


def declared_paths(projects: list[object]) -> list[str]:
    """The paths that `chart` blocks name, as git's paths; a wrong one is left to the chart gate."""
    found = []
    for data in projects:
        block = data.get("chart") if isinstance(data, dict) else None
        for key in project_parts.CHART_PATHS if isinstance(block, dict) else ():
            try:
                found.append(f":(literal){project_parts.folder(str(block.get(key, '')), key)}")
            except ValueError:
                continue
    return found


def part_states(
    folder: Path, bases: list[str], filters: dict[str, bool], openapi: tuple[str, str]
) -> dict[str, str]:
    """run, unchanged, absent or removed for each part, and `site` for the docs site's folder."""
    own, changed, declared = settings_of(folder, bases)
    commits = ["HEAD", *bases]
    paths = {"backend": list(project_parts.BACKEND_MARKS)}
    paths |= {part: [name] for part, name in own.items() if part != "docs"}
    paths["site"] = [own["docs"]]
    there = {
        part: [any(entry(c, name) for name in names) for c in commits]
        for part, names in paths.items()
    }
    files = [tracked(c) for c in commits]
    dockerfiles = sorted({name for found in files for name in found if dockerfile(name)})
    paths["images"] = [project_parts.IMAGE_MANIFEST, *dockerfiles]
    there["images"] = [any(entry(c, name) for name in paths["images"]) for c in commits]
    paths["kind"], there["kind"] = paths["chart"], there["chart"]
    paths["live"], there["live"] = paths["images"], there["images"]
    paths["shell"] = sorted({n for found in files for n in found if n.endswith((".sh", ".bats"))})
    there["shell"] = [any(n.endswith((".sh", ".bats")) for n in found) for found in files]
    markdown = [
        any(
            name.startswith("docs/")
            or (name.endswith(project_parts.DOC_SUFFIXES) and name not in project_parts.USUAL_DOCS)
            for name in found
        )
        for found in files
    ]
    there["docs"] = [a or b for a, b in zip(there["site"], markdown, strict=True)]
    paths["docs"] = paths["site"]
    # A pull request may remove a part only while the project keeps another with code.
    keeps_code = any(there[part][0] for part in project_parts.CODE_PARTS)

    project = read_yaml(Path(head_file(PROJECT)))
    old = [base_project(base, folder) for base in bases]

    def listed_suites(part: str, data: object = project) -> bool:
        """Anything but no list or an empty one: a wrong list must not switch the gate off."""
        if part == "chart":
            # A declared chart without its folder must run, and be red.
            return isinstance(data, dict) and "chart" in data
        found = data.get(f"{part}_suites", []) if isinstance(data, dict) else []
        return part in ("kind", "live") and found != []

    several = charts_folder() is not None
    # An app: what `lint`, `unit-tests` and the cluster tests are there for beside a chart.
    app = builds(commits) or any(any(there[part]) for part in (*project_parts.CODE_PARTS, "images"))

    def state(part: str) -> str:
        if several and part == "chart":
            return "run"  # a folder without a chart is red, and only the job says so
        if several and part == "kind":
            # Absent only where no pull request can use it to drop the tests of an app.
            suites = any(listed_suites(part, one) for one in (project, *old))
            return "run" if app or suites else "absent"
        head, base = there[part][0], any(there[part][1:])
        setting = {"site": "docs", "kind": "chart"}.get(part, part)
        if setting in changed or (part == "backend" and openapi[0] != openapi[1]):
            return "run"
        if not head and not base:
            if listed_suites(part):
                return "run"
            # It ran on the base without its part, so its end is named.
            return "removed" if any(listed_suites(part, one) for one in old) else "absent"
        gone = not head and all(nothing_at("HEAD", name) for name in paths[part])
        if gone and keeps_code and not declared & set(paths[part]):
            return "run" if listed_suites(part) else "removed"
        if part in ("site", *project_parts.ALWAYS):
            return "run"
        if filters.get(project_parts.FILTERS[part]) is not False:
            return "run"
        backend = [*project_parts.BACKEND_PATHS, openapi[0]]
        look = backend if part == "backend" else list(paths[part])
        look += project_parts.DOCS_PATHS if part == "docs" else []
        look += declared_paths([project, *old]) if part == "chart" else []
        look += project_parts.ALSO_UNCHANGED.get(part, [])
        if part in ("images", "kind", "live"):
            look = [f":(literal){name}" for name in paths["images"]]
            look += paths["kind"] if part == "kind" else []
            look += [*project_parts.ALSO_UNCHANGED[part], own["frontend"], own["frontend-astro"]]
            look += [one for c in commits for one in contexts(c)]
        return "unchanged" if untouched(bases[0], look) else "run"

    states = {part: state(part) for part in [*project_parts.FILTERS, "site"]}
    # What a pull request leaves must still pass.
    if "removed" in states.values():
        states = {part: "run" if s == "unchanged" else s for part, s in states.items()}
    return states


# File names that are infrastructure code by themselves: what Checkov reads here is Terraform,
# CloudFormation and Kubernetes. Dockerfiles have their own check (container-hardening).
IAC_NAME = re.compile(r"Chart\.yaml|.+\.(tf|tofu|template)|.+\.(tf|tofu)\.json", re.IGNORECASE)


def has_iac(commit: str) -> bool:
    """Whether the commit holds anything Checkov could read. In doubt it does."""
    if any(IAC_NAME.fullmatch(name.rsplit("/", 1)[-1]) for name in tracked(commit)):
        return True
    spec = ["--", ":(glob,icase)**/*.yaml", ":(glob,icase)**/*.yml", ":(glob,icase)**/*.json"]
    # A manifest, a CloudFormation template, a key written with escapes, which could be either,
    # or a NUL byte (UTF-16), in which none of these can be searched for.
    wanted = (
        ["--all-match", "-e", "apiVersion", "-e", "kind"],
        ["-E", "-e", "AWSTemplateFormatVersion|AWS::"],
        ["-E", "-e", r'\\[xuU][0-9a-fA-F]{2}[^":]*"[[:space:]]*:'],
        ["-P", "-e", r"\x00"],
    )
    for search in wanted:
        done = subprocess.run(  # noqa: S603
            ["git", "grep", "-q", "-a", *search, commit, *spec], check=False
        )
        if done.returncode != 1:  # found, or git could not tell
            return True
    return False


def no_app(states: dict[str, str], commits: list[str]) -> dict[str, str]:
    """What a repository of charts alone, on both sides, cannot have."""
    parts = (*project_parts.CODE_PARTS, "images")
    if charts_folder() is None or any(states[part] != "absent" for part in parts):
        return {}
    if builds(commits):
        return {}
    off = dict.fromkeys(("lint", "unit-tests"), "charts-only") | {"sast": "no-code"}
    # The release of images has nothing to do either, and no workflow of the project calls it.
    off |= dict.fromkeys(("signed-images", "sbom", "vulnerability", "licences"), "no-images")
    return off


def not_needed(states: dict[str, str]) -> dict[str, str]:
    """The gates that no part has to run, each with a reason its policy allows. Else it stays on."""
    off, rules = {}, load_gates()
    for gate, holders in project_parts.gate_parts().items():
        if project_parts.runs(states, holders):
            continue
        if any(states[part] == "unchanged" for part in holders):
            off[gate] = "paths-unchanged"
            continue
        reasons = [project_parts.NO_PART.get(part) for part in holders]
        # A chart without cluster tests: only a repository of charts alone has that.
        only_kind = holders == ("kind",) and charts_folder() is not None
        if only_kind and states["kind"] == "absent" and states["chart"] != "absent":
            reasons = ["no-suites"]
        allowed = [r for r in reasons if r in rules[gate]["not_applicable"]]
        if allowed:
            off[gate] = allowed[0]
    # Without a backend there is no schema to compare, no database and no API to scan.
    if states["backend"] in ("absent", "removed"):
        off["api-compatibility"] = "no-backend"
        off["migration-lint"] = "no-database"
        off["dast"] = "no-backend"
    return off


def planned(folder: Path, base: str | None, off: dict[str, str]) -> dict:
    """The plan of gate_planner.py for the checkout, on a pull request against one base commit."""
    argv = ["--context", "pull_request" if base else "main", "--project", head_file(PROJECT)]
    if os.path.lexists(OVERRIDES):
        argv += ["--overrides", head_file(OVERRIDES)]
    if base:
        project = base_file(base, PROJECT, folder, None, "- unreadable\n")
        argv += ["--base-project", str(project)] if project else ["--base-absent"]
        overrides = base_file(base, OVERRIDES, folder, "[]\n", "{}\n")
        argv += ["--base-overrides", str(overrides)]
    for gate, reason in off.items():
        argv += ["--not-applicable", f"{gate}={reason}"]
    argv += ["--today", datetime.now(UTC).date().isoformat()]
    return json.loads(command(sys.executable, str(OWN / "scripts/gate_planner.py"), "plan", *argv))


def plan_of(folder: Path) -> tuple[str, dict[str, bool]]:
    event = os.environ.get("EVENT_NAME", "")
    pull_request = event == "pull_request"
    if event not in EVENTS:
        raise Refused(f"no plan for the event {event!r}")
    default = os.environ.get("DEFAULT_BRANCH", "")
    # An event of a merged pull request checks out the base branch, but reports on the old head.
    if pull_request and os.environ.get("MERGED", "") != "false":
        raise Refused("the pull request is merged")
    if not pull_request:
        on_default_branch(os.environ.get("REF", ""), default)
    base = fetched(os.environ.get("BASE_SHA", "")) if pull_request else None
    # A pull request can move to another base branch and keep its results: filter only towards main.
    filtered = bool(default) and os.environ.get("BASE_REF", "") == default
    changes = changed_parts(base, filtered)

    # Towards another branch the default branch's bar holds too, for the same reason.
    bases = [base] if filtered or not base else [base, default_tip(default)]
    unchanged = changes if pull_request and filtered else {}
    openapi = openapi_of([b for b in bases if b])
    states = part_states(folder, [b for b in bases if b], unchanged, openapi)
    off = not_needed(states) | no_app(states, ["HEAD", *(b for b in bases if b)])
    if not has_iac("HEAD"):
        off["iac-scan"] = "no-iac"
        if any(has_iac(b) for b in bases if b):
            states["iac"] = "removed"  # named in the summary, like a removed part
    if not os.path.lexists(DATABASE) and not any(b and entry(b, DATABASE) for b in bases):
        off["migration-lint"] = "no-database"
    if not pull_request and os.environ.get("REF", "").startswith("refs/tags/"):
        off["scorecard"] = "tag"  # it judges the default branch, whose own run did that
    plan = planned(folder, bases[0], off)
    if len(bases) > 1:
        plan = both(plan, planned(folder, bases[1], off))
    plan["parts"], plan["openapi_base"] = states, openapi[1]
    plan["release-caller"] = release_caller("HEAD")
    # The runner reads "##[" anywhere in a log line; escaped, the JSON means the same.
    return json.dumps(plan, sort_keys=True).replace("#[", "#\\u005b"), changes


def main() -> int:
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    os.environ.pop("PROJECT_ROOT", None)
    try:
        with tempfile.TemporaryDirectory() as folder:
            plan, changes = plan_of(Path(folder))
        planner = str(OWN / "scripts/gate_planner.py")
        summary = command(sys.executable, planner, "summary", stdin=plan)
        found = json.loads(plan)["parts"]
        for part, state in found.items():
            if state == "removed":
                name = project_parts.NAMES[part]
                print(f"::warning title=Checks removed::no more checks for: {name}")
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.writelines(
                f"**This pull request removes the {project_parts.NAMES[part]}; "
                "its checks no longer run.**\n\n"
                for part, state in found.items()
                if state == "removed"
            )
            out.write(summary)
            out.writelines(f"- changed `{name}`: `{value}`\n" for name, value in changes.items())
            out.writelines(f"- part `{name}`: `{state}`\n" for name, state in found.items())
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"plan={plan}\nchanges={json.dumps(changes)}\n")
    except Exception as error:  # never a partial plan
        print(f"plan_run: {clean(error)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
