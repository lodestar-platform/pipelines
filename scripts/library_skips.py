#!/usr/bin/env python3
"""The Checkov skips that a project's signed chart libraries bring, for `scan_guard.py skips`.

Usage: library_skips.py SCAN RENDER OUT, in the project's checkout, after check-chart-libraries has
passed and scan-iac.sh has left its records in SCAN and the charts that Checkov read in RENDER
(SCAN_RENDER_DIR). OUT gets a JSON list of [chart, check, resource, count].

A pull request may not add a skip. The one exception is a skip that the platform signed: it is
written in the files of a library's package, and only the library made the object that has it. Each
chart with libraries is compared in three renders:
  the project's chart, as Checkov read it;
  the libraries alone: the same chart without its templates, one `include "NAME.all"` for each
  package of `type: library` (another one renders itself);
  the marked libraries: the same, and in the packages' files a random word stands in the key of
  each skip annotation and in each check's name.
A skip counts when its object is there once in each render, is equal in the first two, and in the
third has the same skips, each with the word in both places. scan_guard.py takes it only when
Checkov counted no more skips of that name than there are here. A project cannot know the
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


def render(root: Path, chart: str, work: Path) -> Path:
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
    return out


def objects(folder: Path) -> dict[str, list]:
    """The rendered objects by the name that Checkov gives them, those in a list too. One without a
    name ends it: Checkov names it by its labels, so it could pass for another one."""
    found: dict[str, list] = {}
    waiting: list = []
    if not folder.is_dir():
        raise ValueError("the scan left no render")
    for path in sorted(folder.rglob("*")):
        if path.is_file():
            waiting += yaml.load_all(path.read_text(encoding="utf-8"), Loader=StrictLoader)
    while waiting:
        one = waiting.pop()
        if not isinstance(one, dict):
            continue
        if isinstance(one.get("items"), list) and str(one.get("kind")).endswith("List"):
            waiting += one["items"]
            continue
        meta = one.get("metadata")
        if not isinstance(meta, dict) or not meta.get("name"):
            raise ValueError(f"an object without a name: {one.get('kind')}")
        name = f"{one.get('kind')}.{meta.get('namespace', 'default')}.{meta['name']}"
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


def skipped(value: object, word: str) -> set[str] | None:
    """The checks that an object skips; None when a skip is without the word."""
    found: set[str] = set()
    items = value.items() if isinstance(value, dict) else enumerate(value)
    for key, inner in items:
        if isinstance(key, str) and KEY.search(key):
            check = re.match(rf"({CHECK.pattern[2:-2]}){word}(?![A-Za-z0-9_])", str(inner))
            if not check or not re.search(KEY.pattern + word, key):
                return None
            found.add(check[1])
        elif isinstance(inner, (dict, list)):
            below = skipped(inner, word)
            if below is None:
                return None
            found |= below
    return found


def of_chart(chart: str, read: Path, work: Path) -> list[list]:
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
    renders = [objects(read), objects(render(alone, "chart", work / "2"))]
    unpack(alone / "chart", listed, word)
    renders.append(objects(render(alone, "chart", work / "3")))
    found: Counter = Counter()
    for name in renders[0]:
        same = [one.get(name, []) for one in renders]
        if [len(one) for one in same] == [1, 1, 1] and same[0] == same[1]:
            checks = skipped(same[2][0], word)
            if checks and checks == skipped(same[0][0], ""):
                found.update((check, name) for check in checks)
    return [[chart, check, name, count] for (check, name), count in sorted(found.items())]


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: library_skips.py SCAN RENDER OUT", file=sys.stderr)
        return 2
    scan, rendered, out = (Path(one) for one in argv)
    out.unlink(missing_ok=True)
    rows: list[list] = []
    try:
        charts = (scan / "charts").read_text(encoding="utf-8").split("\0")[:-1]
        for number, chart in enumerate(charts):
            with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as work:
                try:
                    rows += of_chart(chart, rendered / str(number), Path(work))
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
