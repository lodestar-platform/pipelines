#!/usr/bin/env python3
"""Do two renders of a chart hold the same objects?

Usage: render_compare.py FIRST SECOND
  FIRST and SECOND are each one render: a file that `helm template` wrote, or a folder of its
  *.yaml and *.yml files (`helm template --output-dir`).

"The same": each document parsed, its keys and the documents (by kind, namespace and name) in any
order, and the label helm.sh/chart, which names the chart, left out. Nothing else is left out; the
order in a list counts. A difference is one line: kind, namespace/name, path and what happened.
No value of any object is printed.

Exit codes: 0 equal, 1 different, 2 misuse, or a render that cannot be read or holds no object.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

LABEL = "helm.sh/chart"


class Unreadable(Exception):
    pass


class Loader(yaml.SafeLoader):
    """A key that stands twice would silently lose one of its values."""

    def construct_mapping(self, node, deep=False):
        keys = [k.value for k, _ in node.value if k.tag != "tag:yaml.org,2002:merge"]
        if len(keys) != len(set(map(str, keys))):
            raise yaml.MarkedYAMLError(problem_mark=node.start_mark)
        return super().construct_mapping(node, deep)


def shown(text: str) -> str:
    """A name or a key of the render, never more than one line of the log."""
    return text if text.isprintable() else repr(text)


def without_label(value):
    if isinstance(value, list):
        return [without_label(item) for item in value]
    if not isinstance(value, dict):
        return value
    out = {key: without_label(item) for key, item in value.items()}
    metadata = out.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("labels"), dict):
        labels = {k: v for k, v in metadata["labels"].items() if k != LABEL}
        out["metadata"] = metadata | {"labels": labels}
    return out


def documents(file: Path, name: str) -> list:
    """The documents of one file; `name` is how an error names it."""
    try:
        return list(yaml.load_all(file.read_text(encoding="utf-8"), Loader=Loader))
    # Only the place: the text of a parser's error quotes the input, which may hold a secret.
    except yaml.MarkedYAMLError as error:
        line = error.problem_mark.line + 1 if error.problem_mark else "?"
        raise Unreadable(f"{name}: line {line}: not YAML, or a key twice") from None
    except (OSError, yaml.YAMLError, ValueError, TypeError, RecursionError) as error:
        raise Unreadable(f"{name}: cannot be read ({type(error).__name__})") from None


def read(path: Path) -> dict[tuple[str, str, str, str], list]:
    """The documents of one render by (kind, namespace, name, API group)."""
    if path.is_dir():
        files = sorted(p for p in path.rglob("*") if p.suffix in (".yaml", ".yml") and p.is_file())
    else:
        files = [path]
    found: dict[tuple[str, str, str, str], list] = {}
    for file in files:
        for number, document in enumerate(documents(file, str(file)), 1):
            if document is None:
                continue
            metadata = document.get("metadata") if isinstance(document, dict) else None
            name = metadata.get("name") if isinstance(metadata, dict) else None
            kind = document.get("kind") if isinstance(document, dict) else None
            if not (isinstance(kind, str) and kind and isinstance(name, str) and name):
                raise Unreadable(f"{file}: document {number} has no kind and metadata.name")
            api = str(document.get("apiVersion", ""))
            group = api.rpartition("/")[0]
            key = (kind, str(metadata.get("namespace") or "-"), name, group)
            try:
                found.setdefault(key, []).append(without_label(document))
            except RecursionError:
                raise Unreadable(f"{file}: document {number} holds itself") from None
    if not found:
        raise Unreadable(f"{path}: no object in this render")
    return found


def canon(value) -> str:
    """Equal texts are equal values: keys in any order, and 1, true and "1" are three values."""
    if isinstance(value, dict):
        return "{" + ",".join(sorted(f"{canon(k)}:{canon(v)}" for k, v in value.items())) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(canon, value)) + "]"
    return f"{type(value).__name__} {value!r}"


def step(path: str, key) -> str:
    text = str(key)
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", text):
        return f"{path}.{text}" if path else text
    return f"{path}[{json.dumps(text)}]"


def differences(first, second, path=""):
    """(path, what) for every place where the two values differ."""
    if canon(first) == canon(second):
        return
    if isinstance(first, dict) and isinstance(second, dict):
        for key in sorted(first.keys() | second.keys(), key=str):
            if key not in second:
                yield step(path, key), "missing in the second render"
            elif key not in first:
                yield step(path, key), "only in the second render"
            else:
                yield from differences(first[key], second[key], step(path, key))
    elif isinstance(first, list) and isinstance(second, list):
        if sorted(map(canon, first)) == sorted(map(canon, second)):
            yield path, "changed order"
            return
        for place in range(max(len(first), len(second))):
            here = f"{path}[{place}]"
            if place >= len(second):
                yield here, "missing in the second render"
            elif place >= len(first):
                yield here, "only in the second render"
            else:
                yield from differences(first[place], second[place], here)
    else:
        yield path, "changed"


def compare(first: dict, second: dict) -> list[str]:
    lines = []
    for key in sorted(first.keys() | second.keys()):
        kind, namespace, name, _ = key
        what = f"{shown(kind)} {shown(namespace)}/{shown(name)}"
        one, two = first.get(key, []), second.get(key, [])
        doubled = [(len(d), side) for d, side in ((one, "first"), (two, "second")) if len(d) > 1]
        lines += [f"{what}: {count} times in the {side} render" for count, side in doubled]
        if not two:
            lines.append(f"{what}: missing in the second render")
        elif not one:
            lines.append(f"{what}: only in the second render")
        elif not doubled:
            lines += [f"{what}: {path}: {how}" for path, how in differences(one[0], two[0])]
    return lines


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: render_compare.py FIRST SECOND", file=sys.stderr)
        return 2
    try:
        lines = compare(read(Path(argv[0])), read(Path(argv[1])))
    except (Unreadable, RecursionError) as error:
        print(f"render-compare: {shown(str(error))}", file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    if not lines:
        print("render-compare: the two renders are the same")
    return 1 if lines else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
