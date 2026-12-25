#!/usr/bin/env python3
"""pip-audit over every package of each uv.lock of the project. Nothing of the project is installed.

Usage: pip_audit.py OUT, in the project's checkout with its whole history, uv and pip-audit on PATH.

uv writes each lock that git tracks as requirements with their hashes (the whole workspace, all
extras and groups, without the project itself); pip-audit reads those files alone. Markers are taken
off, so that what they would hide here is audited too. OUT keeps the files and the reports. Green
only when every `name==version` of each export is in a report. A pyproject.toml with dependencies
needs a uv.lock in its folder or in the workspace above it, a requirements*.txt one in its folder.

Environment: as scan_guard.py.
Exit codes: 0 nothing found, 1 findings, 3 not (completely) audited, 127 no uv or pip-audit.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from scan_guard import Refused, files, git, removed, shown, summary, trusted

ROW = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;]+)\s*(?:;[^#]*?)?((?:\s+--hash=\S+)+)")


def normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def toml(name: str) -> dict:
    try:
        return tomllib.loads(Path(name).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Refused(f"{shown(name)}: cannot be read as TOML") from error


def depends(data: dict) -> bool:
    project, tool = data.get("project", {}), data.get("tool", {})
    poetry = set(tool.get("poetry", {}).get("dependencies", {})) - {"python"}
    lists = [project.get("dependencies"), tool.get("uv", {}).get("dev-dependencies"), poetry]
    lists += list(project.get("optional-dependencies", {}).values())
    lists += list(data.get("dependency-groups", {}).values())
    return any(lists) or "dependencies" in project.get("dynamic", [])


def under(path: PurePosixPath, patterns: list[str]) -> bool:
    """Part by part, as a shell does; `**` is not understood, so such a member is not covered."""
    return any(
        len(path.parts) == len(parts := PurePosixPath(pattern).parts)
        and all(map(fnmatchcase, path.parts, parts))
        for pattern in patterns
    )


def locked(folder: PurePosixPath, locks: set[str]) -> bool:
    """Whether a lock of this folder, or of the workspace it is a member of, pins its packages."""
    if str(folder / "uv.lock") in locks:
        return True
    for above in folder.parents:
        if str(above / "uv.lock") not in locks:
            continue
        workspace = toml(str(above / "pyproject.toml")).get("tool", {}).get("uv", {})
        workspace = workspace.get("workspace", {})
        below = folder.relative_to(above)
        if under(below, workspace.get("members", [])):
            return not under(below, workspace.get("exclude", []))
    return False


def unlocked(tracked: list[str], locks: set[str]) -> list[str]:
    found = []
    for name in tracked:
        path = PurePosixPath(name)
        if path.name == "pyproject.toml":
            if depends(toml(name)) and not locked(path.parent, locks):
                found.append(name)
        elif (
            fnmatchcase(path.name, "requirements*.txt")
            and str(path.parent / "uv.lock") not in locks
        ):
            text = Path(name).read_text(encoding="utf-8", errors="replace")
            if any(line.strip() and line.strip()[0] != "#" for line in text.splitlines()):
                found.append(name)
    return found


def rows(requirements: Path) -> dict[str, dict[str, set[str]]]:
    """name -> version -> hashes of an export. A line that is none of these cannot be audited."""
    found: dict[str, dict[str, set[str]]] = {}
    text = requirements.read_text(encoding="utf-8").replace("\\\n", " ")
    for line in map(str.strip, text.splitlines()):
        if not line or line.startswith("#"):
            continue
        row = ROW.fullmatch(line)
        if not row:
            raise Refused(f"cannot be audited: {shown(line.split(' --hash')[0])}")
        found.setdefault(normal(row[1]), {}).setdefault(row[2], set()).update(row[3].split())
    return found


def run_pip_audit(pip_audit: str, requirements: Path, report: Path, env: dict) -> tuple[set, list]:
    """The (name, version) that the report lists, and its findings."""
    argv = [pip_audit, "-r", str(requirements), "--require-hashes", "--disable-pip"]
    argv += ["--progress-spinner", "off", "-f", "json", "-o", str(report)]
    report.unlink(missing_ok=True)
    code = subprocess.run(argv, env=env, check=False).returncode
    try:
        deps = json.loads(report.read_text(encoding="utf-8"))["dependencies"]
        skipped = [one["name"] for one in deps if "skip_reason" in one]
        audited = {(normal(o["name"]), o["version"]) for o in deps if "skip_reason" not in o}
        found = [
            (one["name"], one["version"], v["id"]) for one in deps for v in one.get("vulns", [])
        ]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise Refused(f"pip-audit left no readable report (exit {code})") from error
    if skipped:
        raise Refused(f"packages were not audited: {shown(', '.join(skipped))}")
    if code != (1 if found else 0):
        raise Refused(f"pip-audit failed (exit {code})")
    return audited, found


def audit(out: Path) -> int:
    tracked = [
        n.decode("utf-8", "surrogateescape") for n in git("ls-files", "-z").split(b"\0") if n
    ]
    locks = [name for name in tracked if PurePosixPath(name).name == "uv.lock"]
    for name in sorted(files(trusted())):
        if PurePosixPath(name).name == "uv.lock" and name not in tracked:
            removed(name)
    if missing := unlocked(tracked, set(locks)):
        raise Refused(f"Python dependencies without a uv.lock: {shown(', '.join(missing))}")
    if not locks:
        summary("pip-audit: no uv.lock and no Python manifest with dependencies: nothing to audit")
        return 0
    uv, pip_audit = shutil.which("uv"), shutil.which("pip-audit")
    if not uv or not pip_audit:
        summary("pip-audit: no uv or pip-audit, nothing was audited")
        return 127
    out.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("UV_", "PIP_"))}
    env["UV_PYTHON_DOWNLOADS"] = "never"
    export = [uv, "export", "--frozen", "--offline", "--no-config", "--all-packages"]
    export += ["--all-extras", "--all-groups", "--no-emit-workspace"]
    export += ["--format", "requirements-txt", "--output-file"]
    total, findings = 0, []
    for number, lock in enumerate(sorted(locks)):
        whole = out / f"export-{number}.txt"
        whole.unlink(missing_ok=True)
        subprocess.run([*export, str(whole)], cwd=Path(lock).parent, env=env, check=True)
        wanted = rows(whole)
        # One file for each further version of a name: pip-audit takes one of them in a file.
        for turn in range(max(map(len, wanted.values()), default=0)):
            batch = {
                (name, list(versions)[turn]): versions[list(versions)[turn]]
                for name, versions in wanted.items()
                if turn < len(versions)
            }
            requirements = out / f"requirements-{number}-{turn}.txt"
            requirements.write_text(
                "".join(f"{n}=={v} {' '.join(sorted(h))}\n" for (n, v), h in batch.items()),
                encoding="utf-8",
            )
            report = out / f"pip-audit-{number}-{turn}.json"
            audited, found = run_pip_audit(pip_audit, requirements, report, env)
            if lost := sorted(set(batch) - audited):
                raise Refused(f"not in the report: {shown(', '.join(map('=='.join, lost)))}")
            findings += found
            total += len(batch)
    for name, version, identifier in findings:
        summary(f"pip-audit: `{shown(name)} {shown(version)}`: {shown(identifier)}")
    summary(f"pip-audit: {len(locks)} lock(s), {total} package(s), {len(findings)} finding(s)")
    return 1 if findings else 0


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: pip_audit.py OUT", file=sys.stderr)
        return 2
    try:
        return audit(Path(sys.argv[1]).resolve())
    except Exception as error:  # not audited is never green
        summary(f"pip-audit: not audited: {shown(error)}")
        return 3


if __name__ == "__main__":
    sys.exit(main())
