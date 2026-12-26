"""policy/caller-actions.txt is what a project copies into its Actions allow-list.

GitHub checks nested `uses:` too, so a project that calls a shared workflow must allow every
workflow and action that workflow reaches."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
LISTED = ROOT / "policy/caller-actions.txt"
SELF = "lodestar-platform/pipelines"


def used(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                yield value
            yield from used(value)
    elif isinstance(node, list):
        for value in node:
            yield from used(value)


def reached() -> set[str]:
    """Every workflow and action behind the workflows that a project may call."""
    found: set[str] = set()
    todo = sorted((ROOT / ".github/workflows").glob("reusable-*.yml"))
    assert len(todo) > 10
    while todo:
        path = todo.pop()
        name = path.parent if path.name == "action.yml" else path
        line = f"{SELF}/{name.relative_to(ROOT)}@*"
        if line in found:
            continue
        found.add(line)
        for uses in used(yaml.safe_load(path.read_text())):
            own = re.fullmatch(r"(?:\./|\$/)(.+)", uses)
            if not own:
                found.add(f"{uses.partition('@')[0]}@*")
                continue
            target = ROOT / own[1]
            todo.append(target if target.suffix == ".yml" else target / "action.yml")
    return found


def test_the_list_for_callers_is_what_the_shared_workflows_reach():
    lines = LISTED.read_text().splitlines()
    listed = [line for line in lines if line and not line.startswith("#")]
    assert listed == sorted(reached())
