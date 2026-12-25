#!/usr/bin/env python3
"""pip-audit over every package of the project's uv.lock. Nothing of the project is installed.

Usage: pip_audit.py OUT, in the project's checkout with its whole history, uv and pip-audit on PATH.

uv writes the lock as requirements with their hashes (all extras and groups, without the project
itself); pip-audit reads that file alone. OUT keeps both and pip-audit's report. Green only when
every package was audited. Without a uv.lock a project with a pyproject.toml or requirements*.txt
at the top is not audited, and one without both has nothing to audit.

Environment: as scan_guard.py.
Exit codes: 0 nothing found, 1 findings, 3 not (completely) audited, 127 no uv or pip-audit.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from scan_guard import Refused, content, removed, shown, summary, trusted


def audit(out: Path) -> int:
    if not Path("uv.lock").is_file():
        if content(trusted(), "uv.lock") is not None:
            removed("uv.lock")
        if Path("pyproject.toml").exists() or list(Path().glob("requirements*.txt")):
            raise Refused("Python dependencies without a uv.lock")
        summary("pip-audit: no uv.lock and no Python manifest: nothing to audit")
        return 0
    uv, pip_audit = shutil.which("uv"), shutil.which("pip-audit")
    if not uv or not pip_audit:
        summary("pip-audit: no uv or pip-audit, nothing was audited")
        return 127
    out.mkdir(parents=True, exist_ok=True)
    requirements, report = out / "requirements.txt", out / "pip-audit.json"
    for old in (requirements, report):
        old.unlink(missing_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("UV_", "PIP_"))}
    env["UV_PYTHON_DOWNLOADS"] = "never"
    export = [uv, "export", "--frozen", "--offline", "--no-config", "--all-extras"]
    export += ["--all-groups", "--no-emit-workspace", "--format", "requirements-txt"]
    subprocess.run([*export, "--output-file", str(requirements)], env=env, check=True)
    lines = requirements.read_text(encoding="utf-8").splitlines()
    if not any(line.strip() and line.strip()[0] not in "#-" for line in lines):
        summary("pip-audit: the lock holds no package: nothing to audit")
        return 0
    argv = [pip_audit, "-r", str(requirements), "--require-hashes", "--disable-pip"]
    argv += ["--progress-spinner", "off", "-f", "json", "-o", str(report)]
    code = subprocess.run(argv, env=env, check=False).returncode
    try:
        deps = json.loads(report.read_text(encoding="utf-8"))["dependencies"]
        skipped = [one["name"] for one in deps if "skip_reason" in one]
        found = [
            (one["name"], one["version"], v["id"]) for one in deps for v in one.get("vulns", [])
        ]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise Refused(f"pip-audit left no readable report (exit {code})") from error
    for name, version, identifier in found:
        summary(f"pip-audit: `{shown(name)} {shown(version)}`: {shown(identifier)}")
    if not deps or skipped:
        raise Refused(f"packages were not audited: {shown(', '.join(skipped) or 'all')}")
    if code != (1 if found else 0):
        raise Refused(f"pip-audit failed (exit {code})")
    summary(f"pip-audit: {len(deps)} package(s), {len(found)} finding(s)")
    return code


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
