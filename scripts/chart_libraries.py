#!/usr/bin/env python3
"""The committed chart library is the signed one. Run before anything renders, scans or packages a
chart.

Usage: chart_libraries.py [guard|base], in the project's checkout, with
  CHART_DIRECTORY  a chart that must be among those checked (optional)
  CHART_STATE      a file outside the project: the check writes the sums of what it passed
  EVENT_NAME, BASE_SHA, BASE_REF, DEFAULT_BRANCH   the event and its base
guard  Chart.yaml, Chart.lock and what lies below charts/ are still as the check left them
       (CHART_STATE); no network. It runs after the steps that use the chart.
base   in a throwaway checkout of the base that a scan renders: a chart that the check refuses gets
       a Chart.yaml that Helm cannot load, so it does not render there.

Every folder with a Chart.yaml is checked, from what is there: each dependency is exactly the one
file charts/NAME-VERSION.tgz, nothing else lies below charts/, and Chart.lock names the same. A
dependency has an exact version, an oci:// repository and no key that changes what is loaded.
`chart.libraries` of project.yaml (on a pull request the base's too) says which repository may sign
it. The file must be, byte for byte, the one layer of the registry's manifest of NAME:VERSION, and
cosign must find that manifest signed by this repository's reusable-chart-release.yml at a final
tag, for that source repository and the tag NAME-vVERSION. The registry is read anonymously. A
chart without dependencies and without charts/ needs no network.

Needs cosign and curl on PATH. Exit codes: 0 passed (base: done), 1 refused (one line says why),
2 misuse.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml
from chart_release import CHART_NAME, CONFIG_TYPE, LAYER_TYPE
from chart_settings import base_block, block
from gate_planner import StrictLoader, clean, read_yaml
from image_release import NUMBER
from plan_run import PROJECT, default_tip, head_file
from suites import base_commit

RETRY = str(Path(__file__).resolve().parent / "ci" / "retry.sh")
ISSUER = "https://token.actions.githubusercontent.com"
# The signer is fixed here; the settings name only the repository it signed for.
SIGNER = (
    r"^https://github\.com/lodestar-platform/pipelines/\.github/workflows/"
    r"reusable-chart-release\.yml"
    rf"@refs/tags/v{NUMBER}\.{NUMBER}\.{NUMBER}$"
)
VERSION = rf"{NUMBER}\.{NUMBER}\.{NUMBER}(-rc\.{NUMBER})?"
# Helm matches the keys of Chart.yaml in any case: any other key, as written, is refused.
CHART_KEYS = frozenset(
    "apiVersion name version kubeVersion description type keywords home sources dependencies "
    "maintainers icon appVersion deprecated annotations".split()
)
DEPENDENCY_KEYS = {"name", "version", "repository"}
# What helm writes. It matches these in any case too, so any other key is refused.
LOCK_KEYS = {"dependencies", "digest", "generated"}
MOST_PACKED = 5 * 1024 * 1024
MOST_UNPACKED = 20 * 1024 * 1024
MOST_MEMBERS = 1000


class Refused(Exception):
    """A chart is not what was signed, or that cannot be told."""


def need(ok: object, message: str) -> None:
    if not ok:
        raise Refused(message)


def chart_folders() -> list[Path]:
    def unreadable(error: OSError) -> None:
        raise Refused(f"cannot read {error.filename}")

    found = []
    for here, folders, files in os.walk(".", onerror=unreadable):
        folders[:] = sorted(name for name in folders if name != ".git")
        for name in folders:
            path = Path(here, name)
            need(
                not (path.is_symlink() and os.path.lexists(path / "Chart.yaml")),
                f"{path}: a chart behind a link is not checked",
            )
        if "Chart.yaml" in files or "Chart.yaml" in folders:
            found.append(Path(here))
    return sorted(found)


def regular(path: Path) -> bool:
    return os.path.lexists(path) and stat.S_ISREG(path.lstat().st_mode)


def mapping(path: Path) -> dict:
    need(regular(path), f"{path}: not a regular file")
    data = read_yaml(path)
    need(isinstance(data, dict), f"{path}: not a mapping")
    return data


def dependencies(chart: Path) -> list[dict]:
    """The chart's dependencies, when its files are exactly those; else refused."""
    for old in ("requirements.yaml", "requirements.lock"):
        need(not os.path.lexists(chart / old), f"{chart / old}: declare dependencies in Chart.yaml")
    meta = mapping(chart / "Chart.yaml")
    unknown = sorted(set(meta) - CHART_KEYS)
    need(not unknown, f"{chart}/Chart.yaml: unknown keys {', '.join(unknown)}")
    listed = meta.get("dependencies")
    listed = [] if listed is None else listed
    need(isinstance(listed, list), f"{chart}/Chart.yaml: dependencies is not a list")
    names = []
    for one in listed:
        need(isinstance(one, dict), f"{chart}/Chart.yaml: a dependency is not a mapping")
        name = one.get("name")
        need(
            isinstance(name, str) and re.fullmatch(CHART_NAME, name),
            f"{chart}/Chart.yaml: a dependency without a plain name: {name}",
        )
        where = f"{chart}: {name}"
        extra = sorted(set(one) - DEPENDENCY_KEYS)
        need(
            not extra,
            f"{where}: {', '.join(extra)} is refused: only name, version and repository "
            "(alias, condition, tags, import-values and enabled change what is loaded)",
        )
        repository, version = one.get("repository"), one.get("version")
        need(
            isinstance(repository, str) and repository.startswith("oci://"),
            f"{where}: the repository must be an oci:// address, not {repository!r}",
        )
        need(
            isinstance(version, str) and re.fullmatch(VERSION, version),
            f"{where}: {version!r} is not an exact version X.Y.Z or X.Y.Z-rc.N",
        )
        need(name not in names, f"{where}: named twice")
        names.append(name)

    if listed:
        need(meta.get("apiVersion") == "v2", f"{chart}/Chart.yaml needs apiVersion v2")
    lock = chart / "Chart.lock"
    if listed or os.path.lexists(lock):
        need(os.path.lexists(lock), f"{chart}: Chart.lock is missing")
        data = mapping(lock)
        need(
            set(data) == LOCK_KEYS,
            f"{lock}: its keys must be {', '.join(sorted(LOCK_KEYS))}, not {', '.join(data)}",
        )
        locked = data["dependencies"] or []

        def lines(items: list) -> list[str]:
            return sorted(json.dumps(item, sort_keys=True, default=repr) for item in items)

        need(
            isinstance(locked, list) and lines(locked) == lines(listed),
            f"{chart}: Chart.lock does not name what Chart.yaml names (helm dependency update)",
        )

    folder = chart / "charts"
    wanted = {f"{one['name']}-{one['version']}.tgz": one for one in listed}
    there: list[str] = []
    if os.path.lexists(folder):
        need(stat.S_ISDIR(folder.lstat().st_mode), f"{folder}: not a folder")
        there = sorted(os.listdir(folder))
    for file in there:
        need(file in wanted, f"{folder / file}: no dependency of Chart.yaml is this file")
        need(regular(folder / file), f"{folder / file}: not a regular file")
    for file, one in wanted.items():
        need(file in there, f"{chart}: {one['name']}: charts/{file} is not there")
    return listed


def check_inside(data: bytes, name: str, version: str) -> None:
    """The package's own name and version, read in memory."""
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as packed:
        raw = packed.read(MOST_UNPACKED + 1)
    need(len(raw) <= MOST_UNPACKED, "the package unpacks to too much")
    seen: set[str] = set()
    meta = None
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            parts = member.name.split("/")
            need(len(seen) < MOST_MEMBERS, "the package holds too many files")
            need(member.name not in seen, "the package holds a file twice")
            seen.add(member.name)
            need(member.isreg() or member.isdir(), "the package holds a link or a special file")
            need(
                "\\" not in member.name
                and not {"", ".", ".."} & set(parts)
                and parts[0] == name
                and (len(parts) > 1 or member.isdir()),
                f"the package holds a path that is not below {name}/",
            )
            if member.name == f"{name}/Chart.yaml" and member.isreg():
                text = archive.extractfile(member).read().decode("utf-8")  # type: ignore[union-attr]
                meta = yaml.load(text, Loader=StrictLoader)
    need(isinstance(meta, dict), f"the package holds no {name}/Chart.yaml")
    need(not set(meta) - CHART_KEYS, "the package's Chart.yaml has unknown keys")
    found = (meta.get("name"), meta.get("version"))
    need(found == (name, version), f"the package is {found[0]} {found[1]}, not {name} {version}")


def retried(*argv: str) -> None:
    done = subprocess.run(
        ["bash", RETRY, "3", "5", "60", *argv],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        check=False,
    )
    if done.returncode != 0:
        said = [line for line in done.stderr.splitlines() if line and not line.startswith("::")]
        raise Refused(f"{argv[0]}: {said[0] if said else f'status {done.returncode}'}")


def fetch(url: str, out: Path, *headers: str) -> bytes:
    options = [word for header in headers for word in ("-H", header)]
    retried(
        "curl", "--fail", "--silent", "--show-error", "--proto", "=https",
        "--max-filesize", "1000000", *options, "-o", str(out), url,
    )  # fmt: skip
    return out.read_bytes()


def check_signed(one: dict, source: str, data: bytes) -> str:
    """The digest of the signed manifest whose one layer is `data`."""
    name, version = one["name"], one["version"]
    repository = f"{one['repository'].removeprefix('oci://ghcr.io/')}/{name}"
    with tempfile.TemporaryDirectory() as scratch:
        work = Path(scratch)
        url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{repository}:pull"
        token = json.loads(fetch(url, work / "token"))["token"]
        need(re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token), "the registry's token cannot be read")
        manifest = fetch(
            f"https://ghcr.io/v2/{repository}/manifests/{version}",
            work / "manifest",
            f"Authorization: Bearer {token}",
            "Accept: application/vnd.oci.image.manifest.v1+json",
        )
    digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    retried(
        "cosign", "verify", f"ghcr.io/{repository}@{digest}",
        "--certificate-oidc-issuer", ISSUER,
        "--certificate-identity-regexp", SIGNER,
        "--certificate-github-workflow-repository", source,
        "--certificate-github-workflow-ref", f"refs/tags/{name}-v{version}",
    )  # fmt: skip
    found = json.loads(manifest)
    layers = found.get("layers")
    need(
        found.get("config", {}).get("mediaType") == CONFIG_TYPE
        and isinstance(layers, list)
        and len(layers) == 1
        and layers[0].get("mediaType") == LAYER_TYPE,
        "the signed manifest does not hold exactly one chart",
    )
    need(
        layers[0].get("digest") == "sha256:" + hashlib.sha256(data).hexdigest()
        and layers[0].get("size") == len(data),
        "the committed file is not the signed package",
    )
    return digest


def signers() -> tuple[dict, list[dict]]:
    """The libraries of the checkout's settings, and of each base of a pull request."""
    head = block(read_yaml(Path(head_file(PROJECT))), PROJECT) if os.path.lexists(PROJECT) else {}
    base = base_commit()
    commits = [base] if base else []
    branch = os.environ.get("DEFAULT_BRANCH", "")
    if base and os.environ.get("BASE_REF", "") != branch:
        commits.append(default_tip(branch))
    with tempfile.TemporaryDirectory() as scratch:
        return head, [base_block(commit, Path(scratch)) for commit in commits]


def source_of(one: dict, head: dict, bases: list[dict]) -> str:
    wanted = (one["name"], one["repository"])

    def entries(side: dict) -> list[dict]:
        return [e for e in side.get("libraries", []) if (e["name"], e["repository"]) == wanted]

    mine = entries(head)
    need(mine, f"no entry for it and {one['repository']} in chart.libraries of {PROJECT}")
    need(
        all(entries(base) == mine for base in bases),
        f"the base's chart.libraries of {PROJECT} has not the same entry: merge the setting first, "
        "in a pull request of its own",
    )
    return mine[0]["source"]


def check_chart(chart: Path, listed: list[dict], settings: tuple[dict, list[dict]]) -> None:
    """Every dependency of one chart is the signed package."""
    if not listed:
        print(f"chart_libraries: {clean(chart)}: no dependencies, nothing below charts/")
    for one in listed:
        name, version = one["name"], one["version"]
        try:
            source = source_of(one, *settings)
            data = (chart / "charts" / f"{name}-{version}.tgz").read_bytes()
            need(len(data) <= MOST_PACKED, "the package is too big")
            digest = check_signed(one, source, data)
            check_inside(data, name, version)  # only signed bytes are unpacked
        except Exception as error:
            raise Refused(f"{chart}: {name} {version}: {error}") from error
        print(
            f"chart_libraries: {clean(chart)}: {name} {version} is the package signed for "
            f"{source} ({digest})"
        )


def seen(path: Path) -> dict[str, str]:
    """What is at the path and below it, links not followed: its kind, and a file's sum."""
    if not os.path.lexists(path):
        return {}
    mode = path.lstat().st_mode
    if stat.S_ISREG(mode):
        return {str(path): hashlib.sha256(path.read_bytes()).hexdigest()}
    if stat.S_ISLNK(mode):
        return {str(path): f"link to {os.readlink(path)}"}
    found = {str(path): f"kind {stat.S_IFMT(mode)}"}
    if stat.S_ISDIR(mode):
        for name in sorted(os.listdir(path)):
            found |= seen(path / name)
    return found


def sums(chart: Path) -> dict[str, str]:
    return seen(chart / "Chart.yaml") | seen(chart / "Chart.lock") | seen(chart / "charts")


def state_file() -> Path:
    value = os.environ.get("CHART_STATE")
    need(value, "CHART_STATE is not set")
    path = Path(value).resolve()
    need(not path.is_relative_to(Path.cwd().resolve()), "CHART_STATE must lie outside the project")
    return path


def check() -> None:
    state = state_file() if os.environ.get("CHART_STATE") else None
    if state:
        state.unlink(missing_ok=True)
    charts = chart_folders()
    named = os.environ.get("CHART_DIRECTORY")
    need(
        not named or Path(os.path.normpath(named)) in charts,
        f"{named}: no chart was found there to check",
    )
    found = [(chart, dependencies(chart)) for chart in charts]
    if not charts:
        print("chart_libraries: the project has no chart")
    settings = signers() if any(listed for _, listed in found) else ({}, [])
    before = {str(chart): sums(chart) for chart in charts}
    for chart, listed in found:
        check_chart(chart, listed, settings)
    if state:
        state.write_text(json.dumps(before), encoding="utf-8")


def guard() -> None:
    for chart, before in json.loads(state_file().read_text(encoding="utf-8")).items():
        now = sums(Path(chart))
        changed = sorted(n for n in before.keys() | now.keys() if before.get(n) != now.get(n))
        need(not changed, f"{chart}: changed since the check: {', '.join(changed)}")
    print("chart_libraries: the charts' dependencies are as they were checked")


def base() -> None:
    settings = None
    for chart in chart_folders():
        try:
            listed = dependencies(chart)
            if listed and settings is None:
                settings = signers()
            check_chart(chart, listed, settings or ({}, []))
        except Exception as error:
            print(f"::warning title=Base chart not rendered::{clean(error)[:400]}")
            (chart / "Chart.yaml").unlink()  # never written through a link
            (chart / "Chart.yaml").write_text("refused: by chart_libraries.py\n", encoding="utf-8")


COMMANDS = {(): check, ("guard",): guard, ("base",): base}


def main(argv: list[str]) -> int:
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    command = COMMANDS.get(tuple(argv))
    if command is None:
        print("usage: chart_libraries.py [guard|base]", file=sys.stderr)
        return 2
    try:
        command()
    except Exception as error:  # whatever cannot be told is refused
        print(f"::error::chart_libraries: {clean(error)[:400]}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
