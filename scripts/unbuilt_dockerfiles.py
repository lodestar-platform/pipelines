#!/usr/bin/env python3
"""Name every tracked Dockerfile that no image of the manifest builds (only hadolint reads it).

Usage: unbuilt_dockerfiles.py, in the project's checkout, with
  MATRIX  the JSON of `container_matrix.py --matrix` (its `platform_matrix` or its matrix)

Prints a warning for each and adds it to GITHUB_STEP_SUMMARY. It decides nothing.
Exit codes: 0 done; 2 a MATRIX that cannot be read, or git failed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

from gate_planner import clean
from plan_run import dockerfile


def main() -> int:
    try:
        entries = json.loads(os.environ["MATRIX"])["include"]
        built = {os.path.normpath(entry["dockerfile"]) for entry in entries}
        found = subprocess.run(["git", "ls-files", "-z"], stdout=subprocess.PIPE, check=True).stdout
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"unbuilt_dockerfiles: {clean(error)}", file=sys.stderr)
        return 2
    names = [name.decode("utf-8", "replace") for name in found.split(b"\0") if name]
    for name in sorted(n for n in names if dockerfile(n) and n not in built):
        shown = clean(name).replace("`", "'").replace("::", ": :")
        print(f"::warning::{shown}: no image of the manifest builds it, so no image check reads it")
        with open(os.environ.get("GITHUB_STEP_SUMMARY", os.devnull), "a", encoding="utf-8") as out:
            out.write(f"- not built, so not checked as an image: `{shown}`\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
