#!/usr/bin/env python3
"""Say for each gate of a run: required, advisory or off.

Usage:
  gate_planner.py plan --context pull_request|main --project FILE [--overrides FILE]
                       [--base-project FILE --base-overrides FILE | --base-absent]
                       [--not-applicable GATE=REASON]... --today YYYY-MM-DD
  gate_planner.py summary                  (the plan on stdin, Markdown on stdout)
  gate_planner.py expiring --overrides FILE --today YYYY-MM-DD [--days 14]
  gate_planner.py report --project FILE --overrides FILE --today YYYY-MM-DD
                                           (every override as Markdown, the invalid ones too)

docs/gates.md says the rules in plain words. No network, no git.

Exit codes: 0 done, 2 refused: a message on stderr and nothing on stdout.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path

import yaml

POLICY = Path(__file__).resolve().parents[1] / "policy"
RELEASE_WORKFLOW = "reusable-build-sign-attest"
CONTEXTS = ("pull_request", "main")
MODES = ("off", "advisory", "required")  # the weakest first
PROFILES = ("lite", "standard", "production")  # the weakest first
FAIL_LEVELS = ("high", "medium")  # the weakest first
SAST_LEVELS = ("none", "high")  # the weakest first
RUNS_ON = {"main": "runs on main", "pull_request": "runs on pull requests"}
NOT_APPLICABLE = tuple(
    "no-backend no-database no-frontend no-chart no-images no-docs no-iac tag".split()
    + "charts-only no-code no-suites".split()
    + ["paths-unchanged"]
)
PROJECT_KEYS = set(
    "profile name frontends dockerfiles docs_site manifest_folders kind_suites live_suites "
    "chart".split()
)
MAX_DAYS = 90


class PlanError(Exception):
    """The input is refused."""


def clean(value: object) -> str:
    """One line that cannot be a workflow command."""
    text = "".join(char if char.isprintable() else " " for char in str(value))
    return re.sub(r"#(?=\[)", "# ", re.sub(r":(?=:)", ": ", " ".join(text.split())))


class StrictLoader(yaml.SafeLoader):
    """Safe YAML with text keys only, none repeated, and dates left as text."""

    def construct_mapping(self, node, deep=False):
        keys = [key.value for key, _ in node.value if key.tag == "tag:yaml.org,2002:str"]
        if len(keys) != len(node.value) or len(set(keys)) != len(keys):
            line = node.start_mark.line + 1
            raise PlanError(f"line {line}: a repeated, merge or non-text key")
        return super().construct_mapping(node, deep)


StrictLoader.yaml_implicit_resolvers = {
    first: [pair for pair in resolvers if pair[0] != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def read_yaml(path: Path) -> object:
    try:
        return yaml.load(Path(path).read_text(encoding="utf-8"), Loader=StrictLoader)
    except Exception as error:  # whatever stops the reading, the file is refused
        raise PlanError(f"{path}: cannot read it: {error}") from error


def need(ok: bool, message: str) -> None:
    if not ok:
        raise PlanError(message)


def has_keys(value: object, keys) -> bool:
    return isinstance(value, dict) and set(value) == set(keys)


def load_gates() -> dict[str, dict]:
    path = POLICY / "gates.yaml"
    data = read_yaml(path)
    need(has_keys(data, ["gates"]) and isinstance(data["gates"], list), f"{path}: needs `gates`")
    gates = {}
    for item in data["gates"]:
        need(
            isinstance(item, dict)
            and {"id", "description", "not_applicable"} <= set(item)
            and set(item)
            <= {"id", "description", "not_applicable", "floor", "only", "max", "workflow"}
            and isinstance(item["id"], str)
            and item["id"] not in gates
            and isinstance(item.get("floor", False), bool)
            and item.get("only", "main") in CONTEXTS
            and ("workflow" not in item or item.get("only") == "main")
            and item.get("workflow", RELEASE_WORKFLOW) == RELEASE_WORKFLOW
            and item.get("max", "required") in MODES,
            f"{path}: a bad or repeated gate",
        )
        gate, floor, most = item["id"], item.get("floor", False), item.get("max", "required")
        reasons = item["not_applicable"]
        need(
            isinstance(reasons, list)
            and all(r in NOT_APPLICABLE for r in reasons)
            and len(set(reasons)) == len(reasons),
            f"{path}: {gate}: not_applicable must list known reasons, each once",
        )
        allowed = ["no-images"] if gate == "signed-images" else []
        need(not floor or set(reasons) <= set(allowed), f"{path}: {gate}: a floor gate stays")
        need(not floor or most == "required", f"{path}: {gate}: a floor gate has no max")
        runs = (item["only"],) if "only" in item else CONTEXTS
        gates[gate] = {"floor": floor, "runs": runs, "max": most, "not_applicable": reasons}
        gates[gate]["workflow"] = item.get("workflow")
    return gates


def load_profile(name: str, gates: dict[str, dict]) -> dict:
    """A profile file, checked against the gate list and the floor."""
    path = POLICY / "profiles" / f"{name}.yaml"
    data = read_yaml(path)
    need(has_keys(data, ["gates", "settings"]), f"{path}: needs `gates` and `settings`")
    need(has_keys(data["gates"], gates), f"{path}: must list every gate and no other")
    for gate, rule in gates.items():
        row = data["gates"][gate]
        need(has_keys(row, CONTEXTS), f"{path}: {gate} needs {' and '.join(CONTEXTS)}")
        for context, cell in row.items():
            where = f"{path}: {gate} on {context}"
            need(isinstance(cell, dict) and cell.get("mode") in MODES, f"{where}: a bad mode")
            off = cell["mode"] == "off"
            need(has_keys(cell, ["mode", "reason"] if off else ["mode"]), f"{where}: bad keys")
            over = MODES.index(cell["mode"]) > MODES.index(rule["max"])
            need(not over, f"{where}: at most {rule['max']}")
            reason = cell.get("reason")
            need(not off or (isinstance(reason, str) and reason.strip()), f"{where}: no reason")
            if context not in rule["runs"]:
                expected = RUNS_ON[rule["runs"][0]]
                need(off and reason == expected, f"{where}: must be off, `{expected}`")
            else:
                need(reason not in RUNS_ON.values(), f"{where}: the gate runs here")
                need(
                    not rule["floor"] or cell["mode"] == "required",
                    f"{where}: a floor gate must be required",
                )
    settings = data["settings"]
    need(
        has_keys(settings, ["vulnerability", "sast", "scorecard"])
        and has_keys(settings["vulnerability"], ["fail_level", "vex"])
        and settings["vulnerability"]["fail_level"] in FAIL_LEVELS
        and isinstance(settings["vulnerability"]["vex"], bool)
        and has_keys(settings["sast"], ["fail_level"])
        and settings["sast"]["fail_level"] in SAST_LEVELS
        and has_keys(settings["scorecard"], ["threshold"])
        and type(settings["scorecard"]["threshold"]) in (type(None), int, float),
        f"{path}: bad settings",
    )
    return data


def project_profile(path: Path) -> str:
    data = read_yaml(path)
    need(isinstance(data, dict), f"{path}: not a mapping")
    unknown = sorted(set(data) - PROJECT_KEYS)
    need(not unknown, f"{path}: unknown key {', '.join(map(repr, unknown))}")
    profile = data.get("profile", "standard")
    need(profile in PROFILES, f"{path}: profile must be one of {', '.join(PROFILES)}")
    return profile


def read_date(value: str, what: str) -> date:
    need(bool(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value)), f"{what}: use YYYY-MM-DD")
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise PlanError(f"{what}: {error}") from error


def check_override(entry: object, gates: dict, profile: dict, today: date) -> None:
    """Refuse an override; the shape comes from policy/overrides.schema.json."""
    need(isinstance(entry, dict), "not a mapping")
    schema = json.loads((POLICY / "overrides.schema.json").read_text(encoding="utf-8"))["items"]
    properties = schema["properties"]
    unknown = sorted(set(entry) - set(properties))
    need(not unknown, f"unknown key {', '.join(map(repr, unknown))}")
    missing = [key for key in schema["required"] if key not in entry]
    need(not missing, f"missing {', '.join(missing)}")
    gate = entry["gate"]
    need(isinstance(gate, str) and gate in gates, f"unknown gate {gate!r}")
    need(not gates[gate]["floor"], f"`{gate}` is a floor gate and cannot be overridden")
    for key, value in entry.items():
        rule = properties[key]
        if key == "mode" and isinstance(value, bool):
            raise PlanError('mode: write "off" in quotes')
        ok = isinstance(value, str) and (
            value in rule["enum"] if "enum" in rule else re.fullmatch(rule["pattern"], value)
        )
        need(bool(ok), f"bad {key}: {value!r}")
        need(key not in ("reason", "owner") or bool(clean(value)), f"bad {key}: nothing to read")
    context, most = entry["context"], gates[gate]["max"]
    need(MODES.index(entry["mode"]) <= MODES.index(most), f"`{gate}` may be at most {most}")
    need(context in gates[gate]["runs"], f"`{gate}` cannot run on {context}")
    expires = read_date(entry["expires"], "expires")
    need(expires > today, f"expired on {expires}")
    need((expires - today).days <= MAX_DAYS, f"expires more than {MAX_DAYS} days ahead")
    usual = profile["gates"][gate][context]["mode"]
    relaxes = MODES.index(entry["mode"]) < MODES.index(usual)
    need(not relaxes or "adr" in entry, f"relaxes `{gate}` and needs an adr")


def label(number: int, entry: object) -> str:
    if isinstance(entry, dict):
        return f"entry {number} ({entry.get('gate')} on {entry.get('context')})"
    return f"entry {number}"


def read_list(path: Path) -> list:
    data = read_yaml(path)
    need(isinstance(data, list), f"{path}: not a list of overrides")
    return data


def read_overrides(path, gates, profile, today, notes: list | None) -> list[dict]:
    """The valid overrides of a file.

    Without `notes` (the side under review) any problem refuses the run. With `notes` (the base,
    which main already holds) a bad entry is dropped and named there.
    """
    try:
        data = read_list(path)
    except PlanError as error:
        if notes is None:
            raise
        notes.append(f"every base override is dropped: {error}")
        return []
    valid, seen = [], set()
    for number, entry in enumerate(data, 1):
        try:
            check_override(entry, gates, profile, today)
            key = (entry["gate"], entry["context"])
            if key in seen:
                message = "the same gate and context twice"
                need(notes is not None, message)
                notes.append(f"base {label(number, entry)}: {message}; it cannot relax")
            seen.add(key)
            valid.append(entry)
        except PlanError as error:
            message = f"{label(number, entry)}: {error}"
            if notes is None:
                raise PlanError(f"{path}: {message}") from error
            notes.append(f"base {message}; dropped")
    return valid


def resolve(name: str, profile: dict, overrides: list[dict], context: str) -> dict:
    """One side alone: the profile, then its overrides."""
    result = {}
    for gate, row in profile["gates"].items():
        cell = row[context]
        mode, reason = cell["mode"], cell.get("reason", f"profile {name}")
        found = [o for o in overrides if (o["gate"], o["context"]) == (gate, context)]
        if found:
            chosen = [o["mode"] for o in found]
            # Only a base file can repeat a gate, and then nothing in it may relax.
            if len(found) > 1:
                chosen.append(mode)
            mode = max(chosen, key=MODES.index)
            reason = f"override until {min(o['expires'] for o in found)}"
        result[gate] = {"mode": mode, "reason": reason}
    return result


def stricter(base: dict, head: dict) -> dict:
    result = {}
    for gate, mine in head.items():
        theirs = base[gate]
        difference = MODES.index(theirs["mode"]) - MODES.index(mine["mode"])
        if difference > 0:
            result[gate] = {**theirs, "reason": f"from the base: {theirs['reason']}"}
        elif difference < 0:
            result[gate] = {**mine, "reason": f"from the pull request: {mine['reason']}"}
        else:
            result[gate] = mine
    return result


def stricter_settings(one: dict, two: dict) -> dict:
    levels = [s["vulnerability"]["fail_level"] for s in (one, two)]
    findings = [s["sast"]["fail_level"] for s in (one, two)]
    thresholds = [s["scorecard"]["threshold"] for s in (one, two)]
    return {
        "vulnerability": {
            "fail_level": max(levels, key=FAIL_LEVELS.index),
            "vex": one["vulnerability"]["vex"] or two["vulnerability"]["vex"],
        },
        "sast": {"fail_level": max(findings, key=SAST_LEVELS.index)},
        "scorecard": {"threshold": max((t for t in thresholds if t is not None), default=None)},
    }


def not_applicable(values: list[str], gates: dict, context: str) -> dict[str, str]:
    result = {}
    for value in values:
        gate, _, reason = value.partition("=")
        what = f"--not-applicable {value!r}"
        need(gate in gates, f"{what}: unknown gate")
        need(reason in gates[gate]["not_applicable"], f"{what}: not a reason for this gate")
        only_changes = reason == "paths-unchanged"
        need(not only_changes or context == "pull_request", f"{what}: only on a pull request")
        need(gate not in result, f"{what}: the gate is named twice")
        result[gate] = reason
    return result


def need_file(path: Path, flag: str) -> None:
    """A base file the caller did not provide is a wiring error, not bad content."""
    need(path.is_file() and path.stat().st_size > 0, f"{flag} {path}: not a file with content")


def make_plan(args: argparse.Namespace) -> str:
    context = args.context
    has_base = args.base_project is not None or args.base_absent
    if context == "main":
        need(not has_base and args.base_overrides is None, "main takes no base files")
    else:
        both = args.base_project is not None and args.base_absent
        need(not both, "--base-project and --base-absent cannot both be true")
        need(has_base, "a pull request needs --base-project or --base-absent")
        need(
            args.base_overrides is not None,
            "a pull request needs --base-overrides (a file with [] when the base has none)",
        )
        need_file(args.base_overrides, "--base-overrides")
        if not args.base_absent:
            need_file(args.base_project, "--base-project")
    today = read_date(args.today, "--today")
    gates = load_gates()
    skipped = not_applicable(args.not_applicable, gates, context)
    profiles = {name: load_profile(name, gates) for name in PROFILES}
    notes: list[str] = []

    name = project_profile(args.project)
    head = []
    if args.overrides is not None:
        head = read_overrides(args.overrides, gates, profiles[name], today, None)
    plan = resolve(name, profiles[name], head, context)
    settings = profiles[name]["settings"]
    used = [("main" if context == "main" else "pull_request", o) for o in head]

    if context == "pull_request":
        # Without a project file, main runs the standard profile.
        base_name = "standard"
        if args.base_absent:
            notes.append("no base project file (--base-absent): the base runs standard")
        else:
            try:
                base_name = project_profile(args.base_project)
            except PlanError as error:
                base_name = "production"
                notes.append(f"the base project file counts as production: {error}")
        base = read_overrides(args.base_overrides, gates, profiles[base_name], today, notes)
        plan = stricter(resolve(base_name, profiles[base_name], base, context), plan)
        settings = stricter_settings(profiles[base_name]["settings"], settings)
        used += [("base", o) for o in base]
        name = max(name, base_name, key=PROFILES.index)

    for gate, reason in skipped.items():
        plan[gate] = {"mode": "off", "reason": reason}

    overrides: dict[str, dict] = {}
    for side, entry in used:
        key = json.dumps(entry, sort_keys=True)
        if key in overrides and overrides[key]["from"] != side:
            side = "both"
        overrides[key] = {**entry, "from": side}
    result = {
        "profile": name,
        "context": context,
        "gates": plan,
        "settings": settings,
        "overrides": sorted(
            overrides.values(), key=lambda o: (o["gate"], o["context"], o["from"], o["mode"])
        ),
        "notes": [clean(note) for note in notes],
    }
    # The runner reads "##[" anywhere in a log line; escaped, the JSON means the same.
    return json.dumps(result, sort_keys=True).replace("#[", "#\\u005b")


def code(value: object) -> str:
    """Text as a code span: no Markdown, HTML, link, mention or second line comes out of it."""
    return f"`{clean(value).replace('`', chr(39)) or '(empty)'}`"


def summary(_args: argparse.Namespace) -> str:
    try:
        plan = json.loads(sys.stdin.read())
        lines = [
            "## Gate plan",
            "",
            f"Profile {code(plan['profile'])}, context {code(plan['context'])}.",
        ]
        for mode in reversed(MODES):
            lines += ["", f"### {mode.capitalize()}", ""]
            found = [
                f"- {code(gate)}: {code(cell['reason'])}"
                for gate, cell in sorted(plan["gates"].items())
                if cell["mode"] == mode
            ]
            lines += found or ["None."]
        lines += ["", "### Overrides", ""]
        for item in plan["overrides"]:
            line = (
                f"- {code(item['gate'])} on {code(item['context'])}: {code(item['mode'])}, "
                f"ends {code(item['expires'])}, from {code(item['from'])}. "
                f"Reason: {code(item['reason'])}. Owner: {code(item['owner'])}."
            )
            if "adr" in item:
                line += f" ADR: {code(item['adr'])}."
            lines.append(line)
        if not plan["overrides"]:
            lines.append("None.")
        if plan["notes"]:
            lines += ["", "### Notes", ""] + [f"- {code(note)}" for note in plan["notes"]]
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise PlanError(f"the plan on stdin cannot be read: {error!r}") from error
    return "\n".join(lines)


def expiring(args: argparse.Namespace) -> str:
    today = read_date(args.today, "--today")
    need(args.days >= 0, "--days cannot be negative")
    lines = []
    for number, entry in enumerate(read_list(args.overrides), 1):
        try:
            expires = read_date(entry["expires"], "expires")
        except (PlanError, KeyError, TypeError):
            lines.append(f"- entry {number}: no valid end date")
            continue
        if (expires - today).days <= args.days:
            word = "ends" if expires > today else "ended"
            gate, context = code(entry.get("gate")), code(entry.get("context"))
            owner = code(entry.get("owner"))
            lines.append(f"- {gate} on {context}: {word} {code(expires)}, owner {owner}")
    return "\n".join(lines) or f"No override ends within {args.days} days."


def described(entry: dict, word: str) -> str:
    line = (
        f"- {code(entry.get('gate'))} on {code(entry.get('context'))}: "
        f"{code(entry.get('mode'))}, {word} {code(entry.get('expires'))}. "
        f"Reason: {code(entry.get('reason'))}. Owner: {code(entry.get('owner'))}."
    )
    return line + (f" ADR: {code(entry['adr'])}." if "adr" in entry else "")


def report(args: argparse.Namespace) -> str:
    """Every override of the project: the active ones, the expired ones and the refused ones."""
    today, gates = read_date(args.today, "--today"), load_gates()
    profile = load_profile(project_profile(args.project), gates)
    active, expired, refused, seen = [], [], [], set()
    for number, entry in enumerate(read_list(args.overrides), 1):
        if not isinstance(entry, dict):
            refused.append(f"- {code(f'entry {number}: not a mapping')}")
            continue
        key = (str(entry.get("gate")), str(entry.get("context")))
        try:
            expires = read_date(str(entry.get("expires")), "expires")
            if expires <= today:
                expired.append((expires, described(entry, "ended")))
                continue
            check_override(entry, gates, profile, today)
            need(key not in seen, "the same gate and context twice")
            seen.add(key)
            soon = " **Within 14 days.**" if (expires - today).days <= 14 else ""
            active.append((expires, described(entry, "ends") + soon))
        except PlanError as error:
            why = code(f"entry {number}: {error}")
            refused.append(f"{described(entry, 'ends')} Refused: {why}")
    if expired or refused:
        count = len(expired) + len(refused)
        print(f"::warning title=Gate overrides::{count} expired or refused", file=sys.stderr)
    lines = ["## Gate overrides"]
    for title, found in (
        ("Active", [line for _, line in sorted(active)]),
        ("No longer valid", [line for _, line in sorted(expired)]),
        ("Refused", refused),
    ):
        lines += ["", f"### {title}", "", *(found or ["None."])]
    return "\n".join(lines)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(clean(message))


def main(argv: list[str] | None = None) -> int:
    parser = Parser(description=__doc__.splitlines()[0], allow_abbrev=False)
    commands = parser.add_subparsers(required=True)
    plan = commands.add_parser("plan", allow_abbrev=False)
    plan.set_defaults(run=make_plan)
    plan.add_argument("--context", choices=CONTEXTS, required=True)
    plan.add_argument("--project", type=Path, required=True)
    plan.add_argument("--overrides", type=Path)
    plan.add_argument("--base-project", type=Path)
    plan.add_argument("--base-absent", action="store_true")
    plan.add_argument("--base-overrides", type=Path)
    plan.add_argument("--not-applicable", action="append", default=[], metavar="GATE=REASON")
    plan.add_argument("--today", required=True)
    commands.add_parser("summary", allow_abbrev=False).set_defaults(run=summary)
    ending = commands.add_parser("expiring", allow_abbrev=False)
    ending.set_defaults(run=expiring)
    ending.add_argument("--overrides", type=Path, required=True)
    ending.add_argument("--today", required=True)
    ending.add_argument("--days", type=int, default=14)
    listing = commands.add_parser("report", allow_abbrev=False)
    listing.set_defaults(run=report)
    listing.add_argument("--project", type=Path, required=True)
    listing.add_argument("--overrides", type=Path, required=True)
    listing.add_argument("--today", required=True)
    args = parser.parse_args(argv)
    try:
        output = args.run(args)
    except Exception as error:  # never a partial plan
        print(f"gate_planner: {clean(error)}", file=sys.stderr)
        return 2
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
