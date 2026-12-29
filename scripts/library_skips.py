#!/usr/bin/env python3
"""The Checkov skips that a project's signed chart libraries bring, for `scan_guard.py skips`.

Usage: library_skips.py SCAN OUT, in the project's checkout, after check-chart-libraries has passed
and scan-iac.sh has left its records in SCAN. OUT gets a JSON list of
[chart, check, resource, count].

A pull request may not add a skip. The one exception is a skip that the platform signed: it is
written in the files of a library's package, and only the library made the object that has it. Each
chart with libraries is rendered three times, as the scan renders it:
  the project's chart as it is;
  the libraries alone: the same chart without its templates, one `include "NAME.all"` for each
  package of `type: library` (another one renders itself);
  the marked libraries: the same, and in the packages' files a random word stands in the key of
  each skip annotation and in each check's name.
A skip counts when its object is there once in each render, is equal in the first two, and in the
third has the skip with the word in both places and no skip without it. A project cannot know the
word, so no value, template or file of it can make such a skip. A library whose templates use `tpl`
gives none: a value could then run the library's own templates.

Needs helm, bash, jq and yq on PATH; no network. Exit codes: 0 written, 1 not written, 2 misuse.
Without OUT each such skip is a new one.
"""

from __future__ import annotations

import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path

import yaml
from chart_libraries import dependencies
from gate_planner import StrictLoader, clean

RENDER = Path(__file__).resolve().parent / "lib" / "chart.sh"
KEY = re.compile(r"(?i)((?:checkov|bridgecrew|cortex)[a-z.]*/skip)")
CHECK = re.compile(r"\bCKV2?_[A-Z0-9]+_[0-9]+\b")
COMMENT = re.compile(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", re.DOTALL)


def render(root: Path, chart: str, work: Path) -> dict[str, list]:
    """The rendered objects by the name that Checkov gives them."""
    out, home = work / "out", work / "home"
    shutil.rmtree(work, ignore_errors=True)
    out.mkdir(parents=True)
    home.mkdir()
    script = 'set -euo pipefail; warn() { :; }; clean_log() { cat; }; source "$1"; shift; "$@"'
    done = subprocess.run(
        ["bash", "-c", script, "bash", RENDER, "chart::render", "skips", root, chart, out, home],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        timeout=300,
    )
    if done.returncode != 0:
        raise ValueError(f"it does not render: {(done.stderr or 'no message').strip()[-200:]}")
    found: dict[str, list] = {}
    for path in sorted(out.rglob("*")):
        if not path.is_file():
            continue
        for one in yaml.load_all(path.read_text(encoding="utf-8"), Loader=StrictLoader):
            if isinstance(one, dict):
                meta = one.get("metadata") or {}
                name = f"{one.get('kind')}.{meta.get('namespace') or 'default'}.{meta.get('name')}"
                found.setdefault(name, []).append(one)
    return found


def marked(text: str, word: str) -> str:
    return CHECK.sub(lambda m: m[0] + word, KEY.sub(lambda m: m[0] + word, text))


def unpack(chart: Path, listed: list[dict], word: str) -> None:
    """Each package as a folder, with the word in its skips."""
    for one in listed:
        file = chart / "charts" / f"{one['name']}-{one['version']}.tgz"
        with tarfile.open(fileobj=io.BytesIO(file.read_bytes()), mode="r:gz") as packed:
            packed.extractall(chart / "charts", filter="data")
        file.unlink()
        for path in sorted((chart / "charts" / one["name"]).rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            if "templates" in path.parts and re.search(r"\btpl\b", COMMENT.sub("", text)):
                raise ValueError(f"{one['name']} uses tpl: a value could run its templates")
            path.write_text(marked(text, word), encoding="utf-8")


def signed(value: object, word: str) -> set[str] | None:
    """The checks that an object of the marked render skips; None with a skip without the word."""
    found: set[str] = set()
    items = value.items() if isinstance(value, dict) else enumerate(value)
    for key, inner in items:
        if isinstance(key, str) and KEY.search(key):
            check = re.match(rf"({CHECK.pattern[2:-2]}){word}(?![A-Za-z0-9_])", str(inner))
            if not check or not re.search(KEY.pattern + word, key):
                return None
            found.add(check[1])
        elif isinstance(inner, (dict, list)):
            below = signed(inner, word)
            if below is None:
                return None
            found |= below
    return found


def of_chart(chart: str, work: Path) -> list[list]:
    listed = dependencies(Path(chart or "."))
    if not listed:
        return []
    word = f"x{secrets.token_hex(16)}x"
    alone = work / "alone"
    shutil.copytree(chart or ".", alone / "chart", symlinks=True)
    templates = alone / "chart" / "templates"
    if templates.is_symlink():
        raise ValueError("templates is a link")
    shutil.rmtree(templates, ignore_errors=True)
    templates.mkdir()
    for one in listed:
        name = one["name"]
        with tarfile.open(alone / "chart/charts" / f"{name}-{one['version']}.tgz") as packed:
            meta = yaml.load(packed.extractfile(f"{name}/Chart.yaml").read(), Loader=StrictLoader)
        if meta.get("type") == "library":
            (templates / f"{name}.yaml").write_text(f'{{{{ include "{name}.all" . }}}}\n')
    renders = [render(Path.cwd(), chart or ".", work / "1"), render(alone, "chart", work / "2")]
    unpack(alone / "chart", listed, word)
    renders.append(render(alone, "chart", work / "3"))
    found: Counter = Counter()
    for name in renders[0]:
        same = [one.get(name, []) for one in renders]
        if [len(one) for one in same] == [1, 1, 1] and same[0] == same[1]:
            found.update((check, name) for check in signed(same[2][0], word) or ())
    return [[chart, check, name, count] for (check, name), count in sorted(found.items())]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: library_skips.py SCAN OUT", file=sys.stderr)
        return 2
    scan, out = Path(argv[0]), Path(argv[1])
    out.unlink(missing_ok=True)
    rows: list[list] = []
    try:
        for chart in (scan / "charts").read_text(encoding="utf-8").split("\0")[:-1]:
            with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as work:
                try:
                    rows += of_chart(chart, Path(work))
                except Exception as error:
                    said = clean(f"{chart or '.'}: {error}")[:400]
                    print(f"::notice title=Skips of the chart libraries::none counted: {said}")
        out.write_text(json.dumps(rows), encoding="utf-8")
    except Exception as error:
        print(f"library_skips: {clean(error)[:400]}", file=sys.stderr)
        return 1
    print(f"library_skips: {len(rows)} skip(s) come from signed chart libraries")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
