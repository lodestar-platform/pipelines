#!/usr/bin/env python3
"""No configuration file of the project switches a check off.

Usage: config_guard.py hadolint|shellcheck|ct, in the project's checkout, before that check.
  hadolint    .hadolint.yaml and .hadolint.yml: no `no-fail`, no `failure-threshold` none or ignore
  shellcheck  every tracked .shellcheckrc and shellcheckrc: `disable` takes single codes,
              not all or a range
  ct          .github/ct.yaml: only the keys below, with lint-conf and chart-yaml-schema; its
              yamllint configuration ignores no file
What stays ignored or disabled is named, also in GITHUB_STEP_SUMMARY. Comments in the files that are
checked are not looked at: they switch a rule off where a reader sees it.
Exit codes: 0 fine, 1 refused, 2 misuse.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

CT = ".github/ct.yaml"
HADOLINT = (".hadolint.yaml", ".hadolint.yml")
# Keys of ct that neither run a command, pass arguments to helm nor leave a chart out.
# validate-chart-schema and validate-yaml are set on the command line, which wins.
CT_KEYS = {
    "build-id",
    "chart-dirs",
    "chart-repos",
    "chart-yaml-schema",
    "check-version-increment",
    "lint-conf",
    "namespace",
    "release-label",
    "remote",
    "since",
    "skip-clean-up",
    "target-branch",
    "upgrade",
    "validate-chart-schema",
    "validate-maintainers",
    "validate-yaml",
}

# What follows `disable=`: single codes, in one pair of quotes or none.
CODES = re.compile(r"""(["']?)((?:SC)?\d+(?:,(?:SC)?\d+)*)\1(?=\s|$)""")


class Refused(Exception):
    pass


def shown(value: object) -> str:
    """A value of the project's, safe for a log line and the summary."""
    text = " ".join(str(value).split()).replace("`", "'")
    return text.replace("::", ": :").replace("#[", "# [")[:300]


def mapping(name: str) -> dict:
    """The YAML mapping in a file; a key given twice, or anything else, is refused."""
    import yaml  # only the two kinds that read YAML need it

    class Strict(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            keys = [k.value for k, _ in node.value if isinstance(k, yaml.ScalarNode)]
            if len(keys) != len(set(keys)):
                raise Refused(f"{name}: a key is given twice")
            return super().construct_mapping(node, deep)

    try:
        data = yaml.load(Path(name).read_text(encoding="utf-8"), Loader=Strict)
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        raise Refused(f"{name}: cannot be read: {shown(error)}") from error
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise Refused(f"{name}: not a mapping of settings")
    return data


def hadolint() -> list[str]:
    said = []
    for name in HADOLINT:
        if not os.path.lexists(name):
            continue
        data = mapping(name)
        if data.get("no-fail", False) is not False:
            raise Refused(f"{name}: no-fail switches hadolint off")
        threshold = data.get("failure-threshold")
        if threshold is None and "failure-threshold" in data or threshold in ("none", "ignore"):
            raise Refused(f"{name}: this failure-threshold switches hadolint off")
        for key in ("failure-threshold", "ignored", "override"):
            if data.get(key):
                said.append(f"{name}: {key}: {shown(data[key])}")
    return said


def tracked(*patterns: str) -> list[str]:
    command = ["git", "ls-files", "-z", "--", *patterns]
    found = subprocess.run(command, stdout=subprocess.PIPE, check=True).stdout
    return [name.decode("utf-8", "surrogateescape") for name in found.split(b"\0") if name]


def shellcheck() -> list[str]:
    said = []
    names = (".shellcheckrc", "shellcheckrc")
    for name in tracked(*(f":(glob)**/{n}" for n in names)):
        if os.path.islink(name):
            raise Refused(f"{shown(name)}: a link; write the file itself")
        for line in Path(name).read_text(encoding="utf-8", errors="replace").splitlines():
            # Comments too: shellcheck ends a line and a value elsewhere than Python does,
            # so what looks like a comment here may be none there.
            for found in re.finditer("disable=", line):
                value = CODES.match(line, found.end())
                if not value:
                    raise Refused(
                        f"{shown(name)}: disable takes single codes here, not all or a range"
                    )
                said.append(f"{shown(name)}: disable={value[2]}")
    for name in ("scripts/ci/shell-lint-relaxed.txt", "scripts/ci/shell-lint-relaxed.local.txt"):
        if not os.path.isfile(name):
            continue
        lines = Path(name).read_text(encoding="utf-8", errors="replace").splitlines()
        folders = [x.strip() for x in lines if x.strip() and not x.strip().startswith("#")]
        if folders:
            said.append(f"{name}: default checks only, no shfmt: {shown(' '.join(folders))}")
    return said


def yamllint(name: str, seen: set[str]) -> list[str]:
    """What a yamllint configuration, and what it extends, relaxes; `ignore` is refused."""
    if name in seen:
        return []
    seen.add(name)
    data, said = mapping(name), []
    rules = data.get("rules") or {}
    if not isinstance(rules, dict):
        raise Refused(f"{name}: rules is not a mapping")
    for one in (data, *(r for r in rules.values() if isinstance(r, dict))):
        if "ignore" in one or "ignore-from-file" in one:
            raise Refused(f"{name}: ignore leaves files unlinted")
    for rule, setting in rules.items():
        if setting in ("disable", False):
            said.append(f"{name}: rule {shown(rule)} is disabled")
        elif isinstance(setting, dict) and setting.get("level") == "warning":
            said.append(f"{name}: rule {shown(rule)} only warns")
    base = data.get("extends")
    if base is not None:
        said.append(f"{name}: extends {shown(base)}")
        if base not in ("default", "relaxed"):
            said += yamllint(str(base), seen)
    return said


def ct() -> list[str]:
    said, data = [], {}
    if os.path.lexists(CT):
        given = mapping(CT)
        data = {str(key).lower(): value for key, value in given.items()}
        if len(data) != len(given):
            raise Refused(f"{CT}: a key is given twice")
        unknown = sorted(set(data) - CT_KEYS)
        if unknown:
            raise Refused(
                f"{CT}: not taken here, as it may run a command or leave something unlinted: "
                f"{shown(', '.join(unknown))}"
            )
    for key in ("validate-chart-schema", "validate-yaml"):
        if key in data:
            said.append(f"{CT}: {key} has no effect: it is always on")
    # Without them ct looks for files of its own choice, also in .ct, that nobody named here.
    for key in ("chart-yaml-schema", "lint-conf"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise Refused(f"{CT}: {key} has to name a file")
    said.append(f"Chart.yaml is validated by {shown(data['chart-yaml-schema'])} of the project")
    return said + yamllint(data["lint-conf"], set())


def main() -> int:
    kinds = {"hadolint": hadolint, "shellcheck": shellcheck, "ct": ct}
    if len(sys.argv) != 2 or sys.argv[1] not in kinds:
        print("usage: config_guard.py hadolint|shellcheck|ct", file=sys.stderr)
        return 2
    try:
        said = kinds[sys.argv[1]]()
    except Refused as error:
        print(f"config_guard: {error}", file=sys.stderr)
        return 1
    for line in said:
        print(f"config_guard: {line}")
    if said and os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write("".join(f"- not checked in full: `{line}`\n" for line in said))
    return 0


if __name__ == "__main__":
    sys.exit(main())
