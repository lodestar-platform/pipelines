#!/usr/bin/env python3
"""Check this repository's workflows and composite actions.

Usage: check_workflows.py [--root DIR] [--project] [--pins] [--files LIST]
--pins checks another repository for rules a and b only (reusable-baseline.yml).
--project checks another repository's workflows: rules a and b take `./` for what lies in it, b also
another repository's workflow at a full commit with its version comment, and the shared workflows of
ci_hardening_lint.SHARED_WORKFLOWS at a final tag vX.Y.Z; rules c and d, which are about this
repository, are off.

Rules (docs/workflow-rules.md says them in plain words):
  a  a step's `uses:` is a full commit with a `# vX.Y.Z` comment, or `$/.github/actions/<name>`
     for an action that is in this repository
  b  a job's `uses:` is `./.github/workflows/<file>`, and the file exists
  c  no `uses:`, `repository:` or shell text names this repository
  d  `continue-on-error` is only `${{ !inputs.required }}` or `${{ !inputs.required-<gate id> }}`,
     and only in a workflow whose every event is workflow_call or workflow_dispatch and declares
     that input: a boolean that states `default: true` or `required: true`. A gate id is one of
     policy/gates.yaml
  e  top-level `permissions: {}`; every job that runs has `permissions` and `timeout-minutes`
  f  an expression in `run:` names only fixed values (ALLOWED); all else goes through `env:`
  g  a workflow with more than one event under `on:` has the `run-name:` RUN_NAME. With --project
     and --pins this is only reported and never fails

Exit codes: 0 no problem, 1 problems, 2 no file to read or a file that cannot be read.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "infra" / "security"))
from ci_hardening_lint import (  # noqa: E402
    ACCEPTED_BY_TAG,
    SHARED_COMMENT,
    rest_of_line,
    shared_tag_call,
)

OWN_REPOSITORY = "lodestar-platform/pipelines"
PINNED_USES = re.compile(r"[\w.-]+/[\w.-]+(/[\w.-]+)*@[0-9a-f]{40}")
PINNED_IMAGE = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")
VERSION_COMMENT = re.compile(r"\s+#\s+v\d+\.\d+\.\d+(\s.*)?$")
LOCAL_WORKFLOW = re.compile(r"\./\.github/workflows/[\w.-]+\.ya?ml")
BY_REQUIRED = re.compile(r"\$\{\{\s*!\s*inputs\.(required(?:-[\w-]*)?)\s*\}\}")
INPUT_NAME = re.compile(r"required(-.*)?")
# The gates an input `required-<gate id>` may name: the policy beside this script.
GATES_FILE = Path(__file__).resolve().parents[1] / "policy" / "gates.yaml"
GATES = frozenset(g["id"] for g in yaml.safe_load(GATES_FILE.read_text(encoding="utf-8"))["gates"])
SELF_ACTION = re.compile(r"\$/(\.github/actions(?:/[\w.-]+)+)")
# The only contexts a `run:` script may name, besides runner.<name>. No caller chooses their text.
ALLOWED = frozenset(
    "github." + name
    for name in (
        "sha run_id run_number run_attempt repository repository_id workspace action_path "
        "event_name server_url api_url ref_type ref_protected"
    ).split()
)
# One line for every workflow. A push to main gives '': GitHub then shows the commit title.
RUN_NAME = (
    "${{ github.event_name == 'pull_request' && format('PR #{0}: {1}', "
    "github.event.pull_request.number, github.event.pull_request.title) || "
    "github.event_name == 'schedule' && format('scheduled: {0}', github.workflow) || "
    "github.event_name == 'workflow_dispatch' && format('by hand: {0}, {1}', github.workflow, "
    "github.actor) || github.ref_type == 'tag' && format('release {0}', github.ref_name) || '' }}"
)
LITERALS = frozenset(["true", "false", "null", "nan", "infinity"])
TOKEN = re.compile(
    r"(?P<skip>\s+|'(?:[^']|'')*'|-?(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?))"
    r"|(?P<end>\}\})"
    # A name with its properties, and the `(` that makes it a function.
    r"|(?P<name>[A-Za-z_][\w-]*(?:\s*\.\s*(?:[A-Za-z_][\w-]*|\*))*)(?P<call>\s*\()?"
    r"|(?P<open>\()|(?P<close>\))"
    r"|(?P<operator>&&|\|\||==|!=|<=|>=|[!<>,])"
)


def refused_in(script: str) -> list[str]:
    """Why the expressions of a `run:` script are refused; nothing when all are fine."""
    found = []
    position = script.find("${{")
    while position >= 0:
        start, position, depth = position, position + 3, 0
        while True:
            token = TOKEN.match(script, position)
            if token is None:
                shown = " ".join(script[start : start + 60].split())
                return [*found, f"cannot read the expression `{shown}`"]
            position = token.end()
            if token["end"]:
                break
            depth += bool(token["open"] or token["call"]) - bool(token["close"])
            if depth < 0:
                break
            name = "".join((token["name"] or "").split())
            if name and not (token["call"] and "." not in name) and not is_allowed(name):
                found.append(f'pass `{name}` through `env:` and write "$NAME" in the script')
        if depth:
            shown = " ".join(script[start:position].split())
            return [*found, f"cannot read the expression `{shown}`"]
        position = script.find("${{", position)
    return found


def is_allowed(name: str) -> bool:
    lower = name.lower()
    if lower in LITERALS or lower in ALLOWED:
        return True
    return re.fullmatch(r"runner\.[\w-]+", lower) is not None


class UnreadableError(Exception):
    """The file is not a workflow or action that can be checked."""


def pairs(node: yaml.Node | None) -> dict[str, yaml.Node]:
    """The keys and values of a mapping; nothing for any other node."""
    if not isinstance(node, yaml.MappingNode):
        return {}
    return {key.value: value for key, value in node.value}


def items(node: yaml.Node | None) -> list[yaml.Node]:
    return node.value if isinstance(node, yaml.SequenceNode) else []


def is_true(node: yaml.Node | None) -> bool:
    """A real YAML true, not the text "true"."""
    return (
        node is not None and node.tag == "tag:yaml.org,2002:bool" and node.value.lower() == "true"
    )


def text_of(node: yaml.Node | None) -> str:
    return node.value if isinstance(node, yaml.ScalarNode) else ""


def mappings(node: yaml.Node, seen: set[int]):
    """Every mapping in the tree, once. Refuses what GitHub would read differently than we do."""
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, yaml.MappingNode):
        keys = [key.value for key, _ in node.value if isinstance(key, yaml.ScalarNode)]
        if len(keys) != len(node.value) or len(set(keys)) != len(keys) or "<<" in keys:
            msg = f"line {node.start_mark.line + 1}: a repeated, merge or non-text key"
            raise UnreadableError(msg)
        yield node
        children = [value for _, value in node.value]
    else:
        children = items(node)
    for child in children:
        yield from mappings(child, seen)


class File:
    def __init__(self, root: Path, path: Path, project: bool = False, pins: bool = False) -> None:
        self.root = root
        self.project = project or pins
        self.pins_only = pins
        self.name = path.relative_to(root).as_posix()
        self.is_workflow = self.name.startswith(".github/workflows/")
        self.problems: list[tuple[int, str, str]] = []
        self.notes: list[tuple[int, str, str]] = []  # reported, never a failure
        self.source = path.read_text(encoding="utf-8")
        self.top = yaml.compose(self.source, Loader=yaml.SafeLoader)
        if not isinstance(self.top, yaml.MappingNode):
            msg = "not a mapping"
            raise UnreadableError(msg)
        self.all = list(mappings(self.top, set()))

    def add(self, node: yaml.Node, rule: str, message: str) -> None:
        self.problems.append((node.start_mark.line + 1, rule, message))

    def check(self) -> list[tuple[int, str, str]]:
        top = pairs(self.top)
        declared = set() if self.project else self.check_inputs(top)
        if self.is_workflow:
            jobs = pairs(top.get("jobs"))
            if not jobs:
                msg = "a workflow with no jobs"
                raise UnreadableError(msg)
            permissions = top.get("permissions")
            empty = isinstance(permissions, yaml.MappingNode) and not permissions.value
            if not (self.pins_only or empty):
                self.add(permissions or self.top, "e", "the workflow needs `permissions: {}`")
            self.check_run_name(top)
            steps = []
            for name, node in jobs.items():
                job = pairs(node)
                self.check_job(name, node, job, declared)
                steps += items(job.get("steps"))
        else:
            runs = pairs(top.get("runs"))
            self.check_image(runs.get("image"))
            steps = items(runs.get("steps"))
        for step in steps:
            self.check_step(pairs(step), declared)
        if not self.project:
            self.check_own_repository()
        return sorted(self.problems)

    def check_run_name(self, top: dict[str, yaml.Node]) -> None:
        events = top.get("on")
        several = len(pairs(events) or items(events)) > 1
        if several and text_of(top.get("run-name")) != RUN_NAME:
            found = self.notes if self.project else self.problems
            line = top.get("run-name", self.top).start_mark.line + 1
            found.append((line, "g", "this workflow needs the shared `run-name:` line"))

    def check_image(self, image: yaml.Node | None) -> None:
        """A Docker action's image from a registry needs a digest; a Dockerfile is of the commit."""
        target = text_of(image)
        if target.lower().startswith("docker://") and not PINNED_IMAGE.fullmatch(target):
            self.add(image, "a", f"pin `{target}` to its sha256 digest")

    def check_inputs(self, top: dict[str, yaml.Node]) -> set[str]:
        """Rule d for the inputs `required...`; those that every event of the workflow declares."""
        if not self.is_workflow:
            return set()
        events = pairs(top.get("on"))
        declared = []
        for event, settings in events.items():
            inputs = {}
            if event in ("workflow_call", "workflow_dispatch"):
                inputs = pairs(pairs(settings).get("inputs"))
            found = {name: node for name, node in inputs.items() if INPUT_NAME.fullmatch(name)}
            for name, node in found.items():
                self.check_input(name, node)
            declared.append(set(found))
        return set.intersection(*declared) if declared else set()

    def check_input(self, name: str, node: yaml.Node) -> None:
        spec = pairs(node)
        default = spec.get("default")
        if name != "required" and name.removeprefix("required-") not in GATES:
            self.add(node, "d", f"the input `{name}` names no gate of policy/gates.yaml")
        if text_of(spec.get("type")) != "boolean":
            self.add(node, "d", f"the input `{name}` must be a boolean")
        if default is not None and not is_true(default):
            self.add(default, "d", f"the input `{name}` must default to true")
        elif default is None and not is_true(spec.get("required")):
            message = f"the input `{name}` needs `default: true` or `required: true`"
            self.add(node, "d", message)

    def check_continue(self, node: dict[str, yaml.Node], declared: set[str]) -> None:
        value = node.get("continue-on-error")
        if value is None:
            return
        found = BY_REQUIRED.fullmatch(text_of(value))
        if not self.is_workflow:
            self.add(value, "d", "a composite action may not set `continue-on-error`")
        elif not found:
            message = "`continue-on-error` may only be `${{ !inputs.required }}` or that of a gate"
            self.add(value, "d", message)
        elif found[1] not in declared:
            message = (
                f"an event of this workflow has no input `{found[1]}`, so this is never red there"
            )
            self.add(value, "d", message)

    def check_job(
        self, name: str, node: yaml.Node, job: dict[str, yaml.Node], declared: set[str]
    ) -> None:
        if not self.project:
            self.check_continue(job, declared)
        uses = job.get("uses")
        if uses is not None:
            target = text_of(uses)
            if self.project and "/.github/workflows/" in target and not target.startswith("./"):
                ours = target.lower().startswith(OWN_REPOSITORY + "/")
                comment = SHARED_COMMENT if ours else VERSION_COMMENT
                if not (shared_tag_call(target) or self.pinned(uses, comment)):
                    message = f"job `{name}`: pin `{target}` to a commit, `# vX.Y.Z`"
                    self.add(uses, "b", f"{message}; by tag, only {ACCEPTED_BY_TAG}")
            elif not LOCAL_WORKFLOW.fullmatch(target):
                self.add(uses, "b", f"job `{name}` may only call `./.github/workflows/<file>`")
            elif not (self.root / target).is_file():
                self.add(uses, "b", f"job `{name}` calls a file that is not here: {target}")
            return
        if self.pins_only:
            return
        if not isinstance(job.get("permissions"), yaml.MappingNode):
            self.add(node, "e", f"job `{name}` needs its own `permissions` mapping")
        if "timeout-minutes" not in job:
            self.add(node, "e", f"job `{name}` needs `timeout-minutes`")

    def check_step(self, step: dict[str, yaml.Node], declared: set[str]) -> None:
        if not self.project:
            self.check_continue(step, declared)
        uses = step.get("uses")
        if uses is not None:
            self.check_pin(uses)
        run = step.get("run")
        if run is not None and not self.pins_only:
            for message in refused_in(text_of(run)):
                self.add(run, "f", message)

    def check_pin(self, uses: yaml.Node) -> None:
        target = text_of(uses)
        if target.startswith("$/"):
            if not self.is_action_here(target):
                message = f"`{target}` is not an action under `.github/actions` of this repository"
                self.add(uses, "a", message)
            return
        if self.project and target.startswith("./"):
            if not self.is_action_in_project(target):
                self.add(uses, "a", f"`{target}` is no action of this project")
            return
        if PINNED_IMAGE.fullmatch(target):
            return
        if not self.pinned(uses):
            message = f"pin `{target}` to a full commit with a `# vX.Y.Z` comment, or use `$/`"
            self.add(uses, "a", message)

    def pinned(self, uses: yaml.Node, comment: re.Pattern[str] = VERSION_COMMENT) -> bool:
        style = getattr(uses, "style", None)
        rest = rest_of_line(self.source, uses.end_mark.index, style)
        return bool(PINNED_USES.fullmatch(text_of(uses)) and comment.match(rest))

    def is_action_in_project(self, target: str) -> bool:
        parts = target[2:].rstrip("/").split("/")
        folder = self.root.joinpath(*parts)
        return ".." not in parts and any(
            (folder / name).is_file() for name in ("action.yml", "action.yaml")
        )

    def is_action_here(self, target: str) -> bool:
        match = SELF_ACTION.fullmatch(target)
        if match is None or {".", ".."} & set(match[1].split("/")):
            return False
        folder = self.root / match[1]
        # A link could lead to a folder that is not checked.
        return folder.resolve() == folder and any(
            (folder / name).is_file() for name in ("action.yml", "action.yaml")
        )

    def check_own_repository(self) -> None:
        for mapping in self.all:
            for key, value in pairs(mapping).items():
                if (
                    key in ("uses", "repository", "run")
                    and OWN_REPOSITORY in text_of(value).lower()
                ):
                    message = f"`{key}:` names this repository; use `$/` or `./.github/workflows/`"
                    self.add(value, "c", message)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--project", action="store_true", help="check another repository")
    parser.add_argument("--pins", action="store_true", help="only the pins of another one")
    parser.add_argument("--files", type=Path, help="check the files of this NUL-ended list")
    args = parser.parse_args()
    root = args.root.resolve()
    github = root / ".github"
    paths = sorted(
        [*github.glob("workflows/*.yml"), *github.glob("workflows/*.yaml")]
        + [*github.glob("actions/**/action.yml"), *github.glob("actions/**/action.yaml")]
    )
    if args.files:
        listed = args.files.read_text(encoding="utf-8", errors="surrogateescape")
        paths = [root / name for name in listed.split("\0") if name]
    if not paths:
        print(f"check_workflows: no workflow or action under {github}", file=sys.stderr)
        return 2
    found = unreadable = 0
    for path in paths:
        try:
            file = File(root, path, args.project, args.pins)
            problems = file.check()
        except (OSError, UnicodeError, yaml.YAMLError, UnreadableError, RecursionError) as error:
            name = path.relative_to(root).as_posix()
            print(f"check_workflows: {name}: cannot read it: {error}", file=sys.stderr)
            unreadable += 1
            continue
        for line, rule, message in problems:
            print(f"{file.name}:{line}: rule {rule}: {message}")
        for line, rule, message in file.notes:
            print(f"{file.name}:{line}: rule {rule} (report only): {message}")
        found += len(problems)
    if unreadable:
        return 2
    if found:
        return 1
    print(f"check_workflows: {len(paths)} files, no problem")
    return 0


if __name__ == "__main__":
    sys.exit(main())
