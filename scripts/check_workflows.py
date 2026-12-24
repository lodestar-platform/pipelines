#!/usr/bin/env python3
"""Check this repository's workflows and composite actions.

Usage: check_workflows.py [--root DIR]

Rules (docs/README.md says them in plain words):
  a  a step's `uses:` is a full commit with a `# vX.Y.Z` comment, or starts with `$/`
  b  a job's `uses:` is `./.github/workflows/<file>`, and the file exists
  c  no `uses:`, `repository:` or shell text names this repository
  d  `continue-on-error` is only `${{ !inputs.required }}`, and only in a workflow; its input
     `required` is a boolean that states `default: true` or `required: true`
  e  top-level `permissions: {}`; every job that runs has `permissions` and `timeout-minutes`
  f  values from a caller or a pull request reach a `run:` script through `env:` only

Exit codes: 0 no problem, 1 problems, 2 no file to read or a file that cannot be read.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

OWN_REPOSITORY = "lodestar-platform/pipelines"
PINNED_USES = re.compile(r"[\w.-]+/[\w.-]+(/[\w.-]+)*@[0-9a-f]{40}")
PINNED_IMAGE = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")
VERSION_COMMENT = re.compile(r"\s+#\s+v\d+\.\d+\.\d+(\s.*)?$")
LOCAL_WORKFLOW = re.compile(r"\./\.github/workflows/[\w.-]+\.ya?ml")
BY_REQUIRED = re.compile(r"\$\{\{\s*!\s*inputs\.required\s*\}\}")
EXPRESSION = re.compile(r"\$\{\{((?:'(?:[^']|'')*'|[^'])*?)\}\}")
# What a caller or a pull request controls, and the ways to reach it through the whole context.
UNSAFE = re.compile(
    r"\binputs\b|\btojson\s*\(\s*github\s*\)|\bgithub\s*(\[|\.\s*"
    r"(event|head_ref|base_ref|ref|ref_name|actor|triggering_actor)(?![\w-]))",
    re.IGNORECASE,
)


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
    def __init__(self, root: Path, path: Path) -> None:
        self.root = root
        self.name = path.relative_to(root).as_posix()
        self.is_workflow = self.name.startswith(".github/workflows/")
        self.problems: list[tuple[int, str, str]] = []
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
        has_required = self.check_inputs(top)
        if self.is_workflow:
            jobs = pairs(top.get("jobs"))
            if not jobs:
                msg = "a workflow with no jobs"
                raise UnreadableError(msg)
            permissions = top.get("permissions")
            if not isinstance(permissions, yaml.MappingNode) or permissions.value:
                self.add(permissions or self.top, "e", "the workflow needs `permissions: {}`")
            steps = []
            for name, node in jobs.items():
                job = pairs(node)
                self.check_job(name, node, job, has_required)
                steps += items(job.get("steps"))
        else:
            steps = items(pairs(top.get("runs")).get("steps"))
        for step in steps:
            self.check_step(pairs(step), has_required)
        self.check_own_repository()
        return sorted(self.problems)

    def check_inputs(self, top: dict[str, yaml.Node]) -> bool:
        """Rule d for the input `required`; true when the workflow declares it."""
        if not self.is_workflow:
            return False
        events = pairs(top.get("on"))
        declared = False
        for event in ("workflow_call", "workflow_dispatch"):
            node = pairs(pairs(events.get(event)).get("inputs")).get("required")
            if node is None:
                continue
            spec = pairs(node)
            default = spec.get("default")
            if text_of(spec.get("type")) != "boolean":
                self.add(node, "d", "the input `required` must be a boolean")
            if default is not None and not is_true(default):
                self.add(default, "d", "the input `required` must default to true")
            elif default is None and not is_true(spec.get("required")):
                message = "the input `required` needs `default: true` or `required: true`"
                self.add(node, "d", message)
            declared = declared or event == "workflow_call"
        return declared

    def check_continue(self, node: dict[str, yaml.Node], has_required: bool) -> None:
        value = node.get("continue-on-error")
        if value is None:
            return
        if not self.is_workflow:
            self.add(value, "d", "a composite action may not set `continue-on-error`")
        elif not BY_REQUIRED.fullmatch(text_of(value)):
            self.add(value, "d", "`continue-on-error` may only be `${{ !inputs.required }}`")
        elif not has_required:
            self.add(value, "d", "the workflow declares no input `required`, so this is never red")

    def check_job(
        self, name: str, node: yaml.Node, job: dict[str, yaml.Node], has_required: bool
    ) -> None:
        self.check_continue(job, has_required)
        uses = job.get("uses")
        if uses is not None:
            target = text_of(uses)
            if not LOCAL_WORKFLOW.fullmatch(target):
                self.add(uses, "b", f"job `{name}` may only call `./.github/workflows/<file>`")
            elif not (self.root / target).is_file():
                self.add(uses, "b", f"job `{name}` calls a file that is not here: {target}")
            return
        if not isinstance(job.get("permissions"), yaml.MappingNode):
            self.add(node, "e", f"job `{name}` needs its own `permissions` mapping")
        if "timeout-minutes" not in job:
            self.add(node, "e", f"job `{name}` needs `timeout-minutes`")

    def check_step(self, step: dict[str, yaml.Node], has_required: bool) -> None:
        self.check_continue(step, has_required)
        uses = step.get("uses")
        if uses is not None:
            self.check_pin(uses)
        run = step.get("run")
        if run is not None:
            for expression in EXPRESSION.findall(text_of(run)):
                if UNSAFE.search(expression):
                    shown = " ".join(expression.split())
                    self.add(run, "f", f"pass `{shown}` through `env:`, not into `run:`")

    def check_pin(self, uses: yaml.Node) -> None:
        target = text_of(uses)
        if target.startswith("$/") or PINNED_IMAGE.fullmatch(target):
            return
        rest = self.source[uses.end_mark.index :].split("\n", 1)[0]
        if not (PINNED_USES.fullmatch(target) and VERSION_COMMENT.match(rest)):
            message = f"pin `{target}` to a full commit with a `# vX.Y.Z` comment, or use `$/`"
            self.add(uses, "a", message)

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
    root = parser.parse_args().root.resolve()
    github = root / ".github"
    paths = sorted(
        [*github.glob("workflows/*.yml"), *github.glob("workflows/*.yaml")]
        + [*github.glob("actions/**/action.yml"), *github.glob("actions/**/action.yaml")]
    )
    if not paths:
        print(f"check_workflows: no workflow or action under {github}", file=sys.stderr)
        return 2
    found = unreadable = 0
    for path in paths:
        try:
            file = File(root, path)
            problems = file.check()
        except (OSError, UnicodeError, yaml.YAMLError, UnreadableError, RecursionError) as error:
            name = path.relative_to(root).as_posix()
            print(f"check_workflows: {name}: cannot read it: {error}", file=sys.stderr)
            unreadable += 1
            continue
        for line, rule, message in problems:
            print(f"{file.name}:{line}: rule {rule}: {message}")
        found += len(problems)
    if unreadable:
        return 2
    if found:
        return 1
    print(f"check_workflows: {len(paths)} files, no problem")
    return 0


if __name__ == "__main__":
    sys.exit(main())
