"""The names gate: tracked names against NAMING.md (section 17).

Every rule cites its NAMING.md section (N<section>.<n>). A violation is `RULE subject: why`, where
the subject is a path or `path:name`. tools/naming-exceptions.txt holds `RULE glob  # reason`
lines: the rule is an exact id, the subject a glob. The test fails with every violation and every
stale exception. The shared part of NAMING.md must match the checksum on its first line.

Ported from the template's test_names.py. This repository has no OpenTofu and no frontend tree.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FIELDS = 2  # RULE and subject-glob
EXCEPTIONS = "tools/naming-exceptions.txt"

KEBAB = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SNAKE = re.compile(r"^_?[a-z][a-z0-9_]*$")
PY_MODULE = re.compile(r"^_?[a-z0-9][a-z0-9_]*$")  # a migration is <NNNN>_<verb>_<object> (N14.5)
# Root files that GitHub or agents look for are UPPERCASE (N2.5); README.md is one anywhere.
UPPER_ROOT = {
    "AGENTS.md", "CHANGELOG.md", "CLAUDE.md", "CODE_OF_CONDUCT.md", "CODEOWNERS", "CONTRIBUTING.md",
    "CONVENTIONS.md", "LICENSE", "Makefile", "NAMING.md", "README.md", "SECURITY.md", "SUPPORT.md",
}  # fmt: skip
UPPER_ANYWHERE = {"README.md"}
CHECKED = {"sh", "bats", "py", "yml", "yaml", "md", "json", "toml", "tpl", "txt"}
CHECKED |= {"tf", "hcl", "tsv", "mjs", "ts", "tsx", "mts", "cts"}  # N2.4, N6.6, N13.2
# Kebab-case words of two letters or more that stand for a longer word (N1, "Abbreviations").
ABBREVIATIONS = {"cov", "rep", "py", "cfg", "ns", "kc", "kcfg", "tc"}
# N3.3: a prefix a tool reserves (KUBE means kubectl's KUBE_ and KUBECTL_, not KUBESCAPE_).
# The check cannot tell our names from a tool's upstream names (GH_TOKEN is the tool's): each
# upstream read it reports needs a line in tools/naming-exceptions.txt, with "upstream name".
RESERVED = (
    "ACTIONS_", "AWS_", "BATS_", "CLOUDSDK_", "DOCKER_", "GH_", "GIT_", "GITHUB_", "GOOGLE_",
    "HELM_", "KUBE_", "KUBECONFIG", "KUBECTL_", "LC_", "MISE_", "NPM_CONFIG_", "OS_", "OTEL_",
    "RUNNER_", "TF_", "UV_", "XDG_",
)  # fmt: skip
# Names the tools set and we only read (GitHub owns GITHUB_; the runner and cluster set the rest).
UPSTREAM = (
    "GITHUB_",
    "RUNNER_TEMP",
    "XDG_STATE_HOME",
    "KUBECONFIG",
    "KUBERNETES_SERVICE_HOST",
    "HELM_KUBE",
)
# N3.8: a duration names its unit. Only a name whose default is a number is checked: a *_WAIT that
# defaults to 0 or 1 is a boolean, and a default such as 5m carries its unit. A default is a
# `${NAME:-x}` read or a standalone definition (`NAME=x` alone on its line, not `NAME=x cmd`).
DURATION = re.compile(r"(^|_)(TIMEOUT|INTERVAL|DELAY|WAIT|DEADLINE|PERIOD)$")
NUMBER = re.compile(r"\d+(\.\d+)?")
BOOLEAN_DEFAULTS = {"0", "1"}
BOOLEAN_NAME = re.compile(r"(^|_)WAIT$")
SHELL_DEFINITION = re.compile(
    r"""^\s*(?:(?:export|local|readonly)\s+|declare\s+-x\s+)?([A-Z][A-Z0-9_]*)="""
    r"""("[^"]*"|'[^']*'|[^\s"'#;&|()<>$`\\]*)\s*(?:#.*)?$"""
)
SWITCH = re.compile(r"(^|_)(ENABLE|DISABLE)(_|$)|_ON$")
BAD_ENV_WORD = re.compile(r"(^|_)(ENV_NAME|STAGE|LAPTOP)(_|$)")
SUITES = ("unit", "integration", "e2e", "contract", "live")
# N4.1: the whole-system verbs, the only single-word targets.
WHOLE_SYSTEM = {
    "help", "tools", "up", "down", "start", "stop", "check", "status", "plan", "apply", "render",
    "fmt", "lint", "test", "clean",
}  # fmt: skip
# N5.3: the core library stays flat.
CORE_LIBRARIES = {"scripts/lib/common.sh"}
MAKE_TARGET = re.compile(r"^([A-Za-z0-9_.%\- ]+?)\s*:(?!=)(?!:?\s*=)")
MAKE_VAR = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\?|:|::)?=\s*(.*)$")
ENV_DEFAULT = re.compile(r"\$\{([A-Z][A-Z0-9_]*):[-=?]([^}]*)\}")
POSIX_SHEBANG = re.compile(r"#!\s*(/usr/bin/env\s+(da)?sh|(/usr)?/bin/(da)?sh)\s*$")
SHELLCHECK_SH = re.compile(r"#\s*shellcheck\s+shell=sh\b")
LIB_FUNCTION = re.compile(r"_?([a-z][a-z0-9_]*)::[a-z][a-z0-9_]*")
RULE_ID = re.compile(r"^N\d+(\.\d+)?$")
WILDCARDS_ONLY = re.compile(r"^[*?/:\[\]]+$")
WILDCARD = re.compile(r"[*?\[\]]")
FUNCTION = re.compile(r"^\s*(?:function\s+)?([A-Za-z_][\w:.-]*)\s*\(\)\s*\{?")
# N4.1: the area words. NAMING.md is copied word for word and names none, so they are here.
AREAS = {"candidate", "docs", "python", "scripts", "secrets", "workflows"}
HEADER = re.compile(r"<!-- lodestar-naming \S+ sha256=([0-9a-f]{64}) -->\n")
SHARED = re.compile(r"<!-- naming:shared:start -->\n(.*)<!-- naming:shared:end -->", re.DOTALL)
OWN_LABEL = "lodestar-platform.github.io/"  # N7.3
LABEL_KEY = re.compile(r"\b((?:[a-z0-9-]+\.)*lodestar[a-z0-9-]*(?:\.[a-z0-9-]+)+)/[a-z]")


GIT_INIT_HINT = "Run it from the top of a git checkout; for a downloaded copy, `git init` first."
GIT_INSTALL_HINT = "Install git and run it from the top of a git checkout."


Violation = tuple[str, str, str]  # rule, subject, why


def tracked(root: Path) -> list[str]:
    """Tracked and untracked (not ignored) files."""
    run = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],  # noqa: S607
        cwd=root, capture_output=True, check=True,
    )  # fmt: skip
    names = (os.fsdecode(raw) for raw in run.stdout.split(b"\0") if raw)  # surrogateescape
    return sorted(n for n in names if (root / n).is_file())


def escape(text: str) -> str:
    """A printable form of a name that may hold bytes UTF-8 cannot decode."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def copy_defects(root: Path) -> list[str]:
    """The shared part of NAMING.md must be the one its header's checksum names (section 17)."""
    try:
        text = (root / "NAMING.md").read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as err:
        return [f"NAMING.md unreadable: {type(err).__name__}: {err}"]
    header, shared = HEADER.match(text), SHARED.search(text)
    if not header or not shared:
        return ["NAMING.md: no checksum header, or no shared part"]
    if hashlib.sha256(shared.group(1).encode()).hexdigest() != header.group(1):
        return ["NAMING.md: the shared part does not match the checksum on line 1"]
    return []


def read(root: Path, rel: str) -> list[str]:
    try:
        return (root / rel).read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError:
        return []


def file_violations(  # noqa: C901, PLR0911, PLR0912  one rule per branch
    rel: str, python_dirs: set[str]
) -> list[Violation]:
    out: list[Violation] = []
    parts = rel.split("/")
    name = parts[-1]
    ext = name.rsplit(".", 1)[-1] if "." in name else ""
    try:
        rel.encode("utf-8")
    except UnicodeEncodeError:
        return [("N2.4", rel, "a file name is valid UTF-8")]
    for i, d in enumerate(parts[:-1]):  # N2.3, once per directory
        here = "/".join(parts[: i + 1])
        if (
            d.startswith((".", "["))
            or (d.startswith("__") and d.endswith("__"))
            or here in python_dirs
        ):
            continue
        if not KEBAB.match(d):
            out.append(("N2.3", here, "a directory is one lowercase word, else kebab-case"))
            break
    if ext not in CHECKED and name not in UPPER_ROOT and not name.startswith("Dockerfile"):
        return out
    if (
        name in UPPER_ANYWHERE
        or (len(parts) == 1 and name in UPPER_ROOT)
        or name.startswith("Dockerfile")
    ):
        return out
    if name == "__init__.py" or (ext == "tpl" and name.startswith("_")):
        return out
    if ext == "py":  # N2.4 snake_case; a leading _ marks a private module (N13.1)
        if not PY_MODULE.match(name[:-3]):
            out.append(("N2.4", rel, "a Python file is snake_case"))
        return out
    if name.startswith("_") and ext == "sh" and "/lib/" not in rel:  # N2.9
        out.append(("N2.9", rel, "a sourced library lives in a lib/ folder, not under a leading _"))
    elif name.startswith("_"):  # N2.10
        out.append(("N2.10", rel, "a leading _ only where the tool gives it meaning"))
    stem = name.lstrip("_.")  # a leading dot is the tool's (.pre-commit-config.yaml)
    if ext == "yaml" and re.fullmatch(r"[a-z0-9_]+_test\.yaml", stem):  # N11.1 helm-unittest
        return out
    if not all(KEBAB.match(seg) for seg in stem.split(".")):
        rule = "N2.5" if ext == "md" else "N2.4"
        out.append(
            (rule, rel, "a file name is lowercase kebab-case (UPPERCASE only for the root files)")
        )
    if ext == "md" and re.match(r"^\d+-", name) and not re.match(r"^\d{4}-", name):  # N2.6
        out.append(("N2.6", rel, "a sequenced doc carries 4 digits"))
    if ext == "bats" and stem.startswith("devsec-"):  # N11.1: <area>.bats
        out.append(
            ("N11.1", rel, "a bats file is named by its subject, without a repository prefix")
        )
    return out


def runner_pattern_violations(rel: str, text: str) -> list[Violation]:
    """N11.1: the runner's patterns (a function of the file's name and content)."""
    out: list[Violation] = []
    is_test_module = rel.startswith("tests/") and rel.endswith(".py")
    named_wrong = not Path(rel).name.startswith("test_")
    if is_test_module and named_wrong and re.search(r"^def test_", text, re.MULTILINE):
        out.append(("N11.1", rel, "a pytest module is named test_*.py"))
    return out


def target_violations(
    rel: str, target: str, areas: set[str], declared: frozenset[str] | set[str] = frozenset()
) -> list[Violation]:
    """N4.1 and N4.3 for one make target (`version-check-%` is a pattern rule). A target the file
    declares as <suite>-test lets <suite>-test-<variant> through."""
    name = target.removesuffix("%")
    subject = f"{rel}:{target}"
    if not KEBAB.match(name.rstrip("-")) or (name.endswith("-") and "%" not in target):
        return [("N4.1", subject, "a target is kebab-case, with no trailing hyphen")]
    words = name.rstrip("-").split("-")
    out: list[Violation] = []
    if len(words) == 1:
        if words[0] not in WHOLE_SYSTEM:
            out.append(("N4.1", subject, "a single-word target is a whole-system verb"))
    elif len(words) == 2 and words[0] == "test" and words[1] in SUITES:  # noqa: PLR2004
        out.append(("N4.3", subject, "a suite's target is <suite>-test"))
    elif len(words) == 2 and words[1] == "test" and words[0] in SUITES:  # noqa: PLR2004
        pass  # <suite>-test: the one form where a suite word leads
    elif (
        len(words) > 2  # noqa: PLR2004
        and words[1] == "test"
        and words[0] in SUITES
        and f"{words[0]}-test" in declared
    ):
        pass  # <suite>-test-<variant>: one suite, run a particular way
    elif words[0] not in areas:
        out.append(("N4.1", subject, f"{words[0]} is not an area word (NAMING.md)"))
    return out + [("N1", subject, f"spell out {tok}") for tok in words if tok in ABBREVIATIONS]


def make_violations(rel: str, lines: list[str], areas: set[str]) -> list[Violation]:
    out: list[Violation] = []
    declared = {
        t
        for line in lines
        if not line.startswith((" ", "\t", "#", ".")) and (found := MAKE_TARGET.match(line))
        for t in found.group(1).split()
    }
    for line in lines:
        if line.startswith((" ", "\t", "#", ".")) or "=" in line.split(":", 1)[0]:
            continue
        found = MAKE_TARGET.match(line)
        if not found:
            continue
        for target in found.group(1).split():
            if "%" in target and not target.endswith("-%"):
                continue
            out += target_violations(rel, target, areas, declared)
    return out


def env_violations(
    rel: str, reads: dict[str, set[str]], defined: dict[str, set[str]] | None = None
) -> list[Violation]:
    """reads maps each variable name to the defaults the file gives it; defined holds the names it
    only defines (standalone assignments), which N3.8 checks and no other rule."""
    out: list[Violation] = []
    defined = defined or {}
    for name in sorted(reads | defined.keys()):
        subject = f"{rel}:{name}"
        boolean = BOOLEAN_DEFAULTS if BOOLEAN_NAME.search(name) else set()
        values = reads.get(name, set()) | defined.get(name, set())
        if DURATION.search(name) and any(NUMBER.fullmatch(d) and d not in boolean for d in values):
            out.append(("N3.8", subject, "a duration names its unit (_SECONDS)"))
        if name not in reads:
            continue
        if name.startswith(RESERVED) and not name.startswith(UPSTREAM):
            out.append(("N3.3", subject, "a prefix a tool reserves"))
        if SWITCH.search(name):
            out.append(
                ("N3.6", subject, "a switch is <FEATURE>_ENABLED, never ENABLE_ or DISABLE_")
            )
        if BAD_ENV_WORD.search(name):
            out.append(("N1", subject, "the glossary word is env, prod, local"))
        out += [
            ("N1", subject, f"spell out {tok}")
            for tok in name.lower().split("_")
            if tok in ABBREVIATIONS
        ]
    return out


def shell_reads(lines: list[str]) -> dict[str, set[str]]:
    reads: dict[str, set[str]] = {}
    for ln in lines:
        for name, default in ENV_DEFAULT.findall(ln):
            reads.setdefault(name, set()).add(default.strip("\"'"))
    return reads


def shell_definitions(lines: list[str]) -> dict[str, set[str]]:
    """The standalone `NAME=value` lines: they count for N3.8 only."""
    defs: dict[str, set[str]] = {}
    for ln in lines:
        if m := SHELL_DEFINITION.match(ln):
            defs.setdefault(m.group(1), set()).add(m.group(2).strip("\"'"))
    return defs


def make_reads(lines: list[str]) -> dict[str, set[str]]:
    reads = shell_reads(lines)
    for ln in lines:
        m = MAKE_VAR.match(ln)
        if m and m.group(1).isupper():
            reads.setdefault(m.group(1), set()).add(m.group(2).strip())
    return reads


def library_stem(rel: str) -> str | None:
    name = Path(rel).name
    if rel in CORE_LIBRARIES or not name.endswith(".sh"):
        return None
    stem = name[:-3]
    if stem.startswith("_") or stem.endswith("-lib") or "/lib/" in rel:
        return stem.lstrip("_").replace("-", "_")
    return None


def is_posix_sh(lines: list[str]) -> bool:
    """A file run by POSIX sh: an sh shebang, or a `shellcheck shell=sh` directive."""
    shebang = bool(lines) and POSIX_SHEBANG.match(lines[0]) is not None
    return shebang or any(SHELLCHECK_SH.match(ln) for ln in lines)


def shell_violations(  # noqa: C901  one rule per branch
    rel: str, lines: list[str]
) -> list[Violation]:
    out: list[Violation] = []
    lib = library_stem(rel)
    # A test file may define a `<lib>::<fn>()` stub that overrides a library function:
    # a pattern, not a naming violation.
    in_tests = rel.endswith(".bats") or rel.startswith(("tests/", "infra/security/local/tests/"))
    posix = lib is not None and is_posix_sh(lines)
    for line in lines:
        found = FUNCTION.match(line)
        if not found:
            continue
        fn = found.group(1)
        subject = f"{rel}:{fn}"
        if posix:  # N5.3, POSIX sh: dash rejects `::`
            rest = fn.removeprefix(f"_{lib}_" if fn.startswith("_") else f"{lib}_")
            if "::" in fn or rest == fn or not SNAKE.match(rest):
                out.append(("N5.3", subject, f"a POSIX sh library function is {lib}_<verb>"))
        elif "::" in fn:  # N5.3: <library>::<verb>, the library being the file stem
            m = LIB_FUNCTION.fullmatch(fn)
            if not m:
                out.append(("N5.3", subject, "a library function is <library>::<verb>"))
            elif lib is None:
                if in_tests:
                    continue
                out.append(("N5.3", subject, "only a library file defines <library>:: names"))
            elif m.group(1) != lib:
                out.append(("N5.3", subject, f"the prefix is the file stem: {lib}::<verb>"))
        elif not SNAKE.match(fn):
            out.append(("N5.2", subject, "a function is snake_case"))
        elif lib is not None:
            out.append(("N5.3", subject, f"a library function is {lib}::<verb>"))
    return out


def workflow_violations(rel: str, text: str) -> list[Violation]:
    """N8.1 the `name:` says the file's words; N8.2 job ids are kebab-case (the file is N2.4).

    A name may add words ("Build, sign and attest"); `reusable-` is not one of them."""
    loaded = yaml.safe_load(text)
    stem = Path(rel).stem
    out: list[Violation] = []
    words = [w.lower() for w in re.findall(r"[A-Za-z0-9]+", str(loaded.get("name", "")))]
    rest = iter(words)
    if not all(word in rest for word in stem.removeprefix("reusable-").split("-")):
        out.append(("N8.1", rel, "`name:` has the file stem's words, in order"))
    # YAML 1.1 reads the key `on` as True.
    events = loaded.get("on", loaded.get(True))
    events = {events} if isinstance(events, str) else set(events or ())
    if events == {"workflow_call"} and not stem.startswith("reusable-"):
        out.append(("N8.1", rel, "a called workflow is reusable-<name>.yml"))
    out += [
        ("N8.2", f"{rel}:{job}", "a job id is kebab-case")
        for job in loaded.get("jobs", {})
        if not KEBAB.match(job)
    ]
    return out


def label_violations(rel: str, lines: list[str]) -> list[Violation]:
    """N7.3: our label and annotation keys go under one prefix."""
    return [
        ("N7.3", f"{rel}:{prefix}", f"our label prefix is {OWN_LABEL}")
        for line in lines
        for prefix in LABEL_KEY.findall(line)
        if f"{prefix}/" != OWN_LABEL
    ]


def fixture_violations(rel: str) -> list[Violation]:
    """N11.4: tests/fixtures/<area>/<case>/, a case being pass-<case> or fail-<case>."""
    parts = rel.split("/")
    if "fixtures" not in parts[:-1]:
        return []
    below = parts[parts.index("fixtures") + 1 :]
    if len(below) < 3 or any(p.split("-")[0] in ("pass", "fail") for p in below[1:-1]):  # noqa: PLR2004
        return []
    return [("N11.4", "/".join(parts[: -len(below) + 2]), "a case is pass-<case> or fail-<case>")]


def root_violations(rel: str, lines: list[str]) -> list[Violation]:
    """N1: the repository root is REPO_ROOT. Tests may set the other name for a script."""
    if "tests" in rel.split("/") or Path(rel).suffix not in {".sh", ".py", ".mjs", ".yml"}:
        return []
    if any(re.search(r"\bPROJECT_ROOT\b", line) for line in lines):
        return [
            ("N1", f"{rel}:PROJECT_ROOT", "the glossary word for the repository root is REPO_ROOT")
        ]
    return []


def find_violations(root: Path, files: list[str] | None = None) -> list[Violation]:
    files = tracked(root) if files is None else files
    python_dirs = {
        "/".join(Path(f).parts[:i])
        for f in files
        if f.endswith("__init__.py")
        for i in range(1, len(Path(f).parts))
    }
    out: list[Violation] = []
    for rel in files:
        out += file_violations(rel, python_dirs)
        out += fixture_violations(rel)
        lines = read(root, rel)
        out += root_violations(rel, lines)
        if rel.startswith((".github/", "charts/", "policy/")):
            out += label_violations(rel, lines)
        if rel.startswith(".github/workflows/"):
            out += workflow_violations(rel, "\n".join(lines))
        if Path(rel).suffix not in {".sh", ".bats", ".py"} and rel != "Makefile":
            continue
        out += runner_pattern_violations(rel, "\n".join(lines))
        if rel == "Makefile":
            out += make_violations(rel, lines, AREAS)
            out += env_violations(rel, make_reads(lines))
            out += [
                ("N3.1", f"{rel}:{m.group(1)}", "a make variable is UPPER_SNAKE")
                for ln in lines
                if (m := MAKE_VAR.match(ln))
                and not m.group(1).isupper()
                and "_" not in m.group(1)[:1]
            ]
        elif rel.endswith((".sh", ".bats")):
            out += env_violations(rel, shell_reads(lines), shell_definitions(lines))
            out += shell_violations(rel, lines)
    return sorted({(r, escape(s), w) for r, s, w in out})


def subject_defect(subject: str) -> str | None:
    """Why an exceptions-file subject is a defect (a path needs a segment with no wildcard)."""
    if WILDCARDS_ONLY.match(subject):
        return "is only wildcards"
    path, _, name = subject.partition(":")
    if all(WILDCARD.search(seg) for seg in path.split("/")):
        return "names no real place (a path segment with no wildcard)"
    if ":" in subject and not name.strip("*?[]"):
        return "names only wildcards after the colon"
    return None


def exception_entries(root: Path) -> tuple[list[Violation], list[str]]:
    """The exceptions file's lines as (rule, subject-glob, reason), and its defects."""
    path = root / EXCEPTIONS
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        return [], [f"{EXCEPTIONS}: missing or unreadable ({type(err).__name__})"]
    entries: list[Violation] = []
    defects: list[str] = []
    seen: dict[tuple[str, str], int] = {}  # (rule, subject) -> the line that gave it first
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        head, _, reason = line.partition("#")
        fields = head.split()
        where = f"{EXCEPTIONS}:{n}"
        if len(fields) != FIELDS or not reason.strip():
            defects.append(f"{where}: a line is `RULE subject-glob  # reason`")
        elif not RULE_ID.match(fields[0]):
            defects.append(f"{where}: the rule {fields[0]} is not an exact id like N5.3")
        elif why := subject_defect(fields[1]):
            defects.append(f"{where}: the subject {fields[1]} {why}")
        elif (fields[0], fields[1]) in seen:
            first = seen[fields[0], fields[1]]
            defects.append(f"{where}: duplicate of {EXCEPTIONS}:{first} ({fields[0]} {fields[1]})")
        else:
            seen[fields[0], fields[1]] = n
            entries.append((fields[0], fields[1], reason.strip()))
    return entries, defects


def setup_defects(root: Path) -> list[str]:
    """Defects in the repository's own naming setup."""
    return copy_defects(root) + exception_entries(root)[1]


def check(root: Path, files: list[str] | None = None) -> list[str]:
    """The violations that no exception covers, plus the exceptions that match nothing."""
    exceptions = exception_entries(root)[0]
    used: set[int] = set()
    left: list[Violation] = []
    for rule, subject, why in find_violations(root, files):
        hits = [
            i
            for i, (r, g, _) in enumerate(exceptions)
            if r == rule and fnmatch.fnmatchcase(subject, g)
        ]
        used.update(hits)
        if not hits:
            left.append((rule, subject, why))
    stale = [
        ("exceptions", f"{r} {g}", "matches nothing: remove it")
        for i, (r, g, _) in enumerate(exceptions)
        if i not in used
    ]
    return [f"{r} {s}: {w}" for r, s, w in sorted(left + stale)]


def run_names(root: Path) -> None:
    defects = setup_defects(root)
    if defects:
        pytest.fail("names: the naming setup is broken\n" + "\n".join(defects), pytrace=False)
    if violations := check(root):
        text = f"names: {len(violations)} violations (NAMING.md)\n" + "\n".join(violations)
        pytest.fail(text, pytrace=False)


def test_names_follow_naming_md() -> None:
    run_names(ROOT)


# ----- the check itself, on a small fixture tree -----


def naming_md(shared: str = "rules\n") -> str:
    digest = hashlib.sha256(shared.encode()).hexdigest()
    return (
        f"<!-- lodestar-naming 1.0.0 sha256={digest} -->\n"
        f"<!-- naming:shared:start -->\n{shared}<!-- naming:shared:end -->\n"
    )


def fixture_tree(tmp_path: Path, exceptions: str | None = None) -> Path:
    files = {
        "NAMING.md": naming_md(),
        "README.md": "x\n",
        "scripts/good-script.sh": "#!/bin/sh\nrun_it() { :; }\n",
        "scripts/Bad_Script.sh": "#!/bin/sh\nrunIt() { :; }\nx=${HELM_WAIT:-1}\n",
        "scripts/lib/common.sh": "die() { :; }\n",
        EXCEPTIONS: exceptions or "N2.4 scripts/Bad_Script.sh  # an upstream name\n",
    }
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    return tmp_path


def fixture_files(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)  # noqa: S607


def test_the_gate_fails_with_every_violation(tmp_path: Path) -> None:
    root = fixture_tree(tmp_path)
    git(root, "init", "-q")
    with pytest.raises(pytest.fail.Exception, match="runIt"):
        run_names(root)


# ----- N4.1, N4.3: make targets -----


def targets(*names: str) -> list[str]:
    lines = [f"{name}:" for name in names]
    return [f"{r} {s}" for r, s, _ in make_violations("Makefile", lines, {"kind", "docs"})]


def test_a_suite_target_is_suite_dash_test() -> None:
    assert targets("unit-test", "e2e-test") == []
    assert targets("test-unit") == ["N4.3 Makefile:test-unit"]


def test_a_test_target_that_is_no_suite_is_not_an_area() -> None:
    assert targets("test-fast") == ["N4.1 Makefile:test-fast"]
    assert targets("unit-build") == ["N4.1 Makefile:unit-build"]
    assert targets("unit-test-fast") == ["N4.1 Makefile:unit-test-fast"]


def test_a_suite_variant_needs_the_suites_own_test_target() -> None:
    assert targets("unit-test", "unit-test-html") == []
    assert targets("nosuch-test-html") == ["N4.1 Makefile:nosuch-test-html"]
    assert targets("unit-test-html") == ["N4.1 Makefile:unit-test-html"]
    assert targets("unit-test", "e2e-test-html") == ["N4.1 Makefile:e2e-test-html"]
    # Only a suite word: an other word with its own `-test` target is no suite.
    assert targets("nosuch-test", "nosuch-test-html") == [
        "N4.1 Makefile:nosuch-test",
        "N4.1 Makefile:nosuch-test-html",
    ]


def test_a_single_word_target_is_a_whole_system_verb() -> None:
    assert targets("check", "test", "lint", "tools", "clean") == []
    assert targets("shellcheck", "deploy", "all") == [
        "N4.1 Makefile:shellcheck", "N4.1 Makefile:deploy", "N4.1 Makefile:all",
    ]  # fmt: skip


def test_an_area_target_and_a_trailing_hyphen() -> None:
    assert targets("kind-up", "docs-check") == []
    assert targets("version-check-") == ["N4.1 Makefile:version-check-"]
    assert sorted(targets("test-cov-html")) == [
        "N1 Makefile:test-cov-html",
        "N4.1 Makefile:test-cov-html",
    ]


# ----- N3.8, N3.3: environment names -----


def env(*lines: str) -> list[str]:
    return [f"{r} {s}" for r, s, _ in env_violations("a.sh", shell_reads(list(lines)))]


def test_a_duration_is_flagged_only_when_its_default_is_a_number() -> None:
    assert env("x=${FOO_TIMEOUT:-30}") == ["N3.8 a.sh:FOO_TIMEOUT"]
    assert env("x=${FOO_WAIT:-1}", "x=${BAR_WAIT:-0}") == []  # booleans
    assert env("x=${FOO_TIMEOUT:-5m}", "x=${FOO_TIMEOUT_SECONDS:-30}") == []
    assert env("x=${FOO_TIMEOUT:-}") == []


def test_a_standalone_definition_counts_like_a_default_read() -> None:
    def defined(*lines: str) -> list[str]:
        ls = list(lines)
        return [
            f"{r} {s}" for r, s, _ in env_violations("a.sh", shell_reads(ls), shell_definitions(ls))
        ]

    assert defined("FOO_TIMEOUT=30") == ["N3.8 a.sh:FOO_TIMEOUT"]
    assert defined("  export FOO_TIMEOUT=30  # seconds") == ["N3.8 a.sh:FOO_TIMEOUT"]
    assert defined("local FOO_DELAY=2", "readonly BAR_WAIT=5") == [
        "N3.8 a.sh:BAR_WAIT", "N3.8 a.sh:FOO_DELAY",
    ]  # fmt: skip
    assert defined("declare -x FOO_TIMEOUT=30") == ["N3.8 a.sh:FOO_TIMEOUT"]
    # A value passed to one run, or several assignments on a line, is not a definition.
    assert defined("FOO_TIMEOUT=33 run bash x.sh", "FOO_TIMEOUT=1 make x") == []
    assert defined("FOO_TIMEOUT=30 BAR=1", "FOO_TIMEOUT=30; x") == []
    assert defined("FOO_TIMEOUT=5m", "FOO_TIMEOUT_SECONDS=30") == []
    assert defined("PY=3", "GIT_CEILING_DIRECTORIES=/x") == []  # only N3.8 reads definitions
    mk = make_reads(["FOO_TIMEOUT ?= 30", "BAR_DELAY := 4", "BAZ_PERIOD = 9"])
    assert [f"{r} {s}" for r, s, _ in env_violations("Makefile", mk)] == [
        "N3.8 Makefile:BAR_DELAY", "N3.8 Makefile:BAZ_PERIOD", "N3.8 Makefile:FOO_TIMEOUT",
    ]  # fmt: skip


def test_only_a_wait_defaulting_to_zero_or_one_is_a_boolean() -> None:
    assert env("x=${FOO_WAIT:-0}", "x=${BAR_WAIT:-1}") == []
    assert env("x=${FOO_TIMEOUT:-1}") == ["N3.8 a.sh:FOO_TIMEOUT"]
    assert env("x=${FOO_DELAY:-0}") == ["N3.8 a.sh:FOO_DELAY"]
    assert env("x=${FOO_WAIT:-2}") == ["N3.8 a.sh:FOO_WAIT"]
    assert env("x=${FOO_TIMEOUT:-5m}", "x=${FOO_DELAY:-}") == []


def test_a_reserved_prefix_is_flagged_but_an_upstream_read_is_not() -> None:
    assert env("${HELM_RELEASE:-x}") == ["N3.3 a.sh:HELM_RELEASE"]
    assert env("${GITHUB_SHA:-}", "${KUBECONFIG:-}") == []


def test_the_repository_root_has_one_name() -> None:
    found = root_violations("scripts/a.sh", ['cd "${PROJECT_ROOT}"'])
    assert [(r, s) for r, s, _ in found] == [("N1", "scripts/a.sh:PROJECT_ROOT")]
    assert root_violations("tests/scripts/a.sh", ["PROJECT_ROOT=x"]) == []
    assert root_violations("scripts/a.sh", ['cd "${REPO_ROOT}"', "LIB_PROJECT_ROOTS=1"]) == []


# ----- N5.3: library function names -----


def shell(rel: str, *lines: str) -> list[str]:
    return [f"{r} {s}" for r, s, _ in shell_violations(rel, list(lines))]


def test_the_library_prefix_is_the_file_stem() -> None:
    assert shell("scripts/lib/bar-lib.sh", "bar_lib::run() {") == []
    assert shell("scripts/lib/bar-lib.sh", "foo::x() {") == ["N5.3 scripts/lib/bar-lib.sh:foo::x"]
    assert shell("scripts/lib/bar-lib.sh", "_bar_lib::helper() {") == []
    assert shell("scripts/run.sh", "foo::x() {") == ["N5.3 scripts/run.sh:foo::x"]
    assert shell("tests/scripts/stub.bats", "foo::bar() {") == []
    assert shell("infra/security/local/tests/stub.bats", "foo::bar() {") == []


def test_a_posix_sh_library_uses_underscores_not_double_colons() -> None:
    lib = "charts/x/files/pg-client-lib.sh"
    heads = ("#!/bin/sh", "#!/usr/bin/env sh", "#!/usr/bin/sh", "#!/bin/dash", "#!/usr/bin/dash")
    for head in (*heads, "#!/usr/bin/env dash"):
        assert shell(lib, head, "pg_client_lib_read_cred() {", "_pg_client_lib_x() {") == []
        assert shell(lib, head, "pg_client_lib::connect() {") == [
            f"N5.3 {lib}:pg_client_lib::connect"
        ]
        assert shell(lib, head, "pg_client_lib_BadName() {") == [
            f"N5.3 {lib}:pg_client_lib_BadName"
        ]
        assert shell(lib, head, "_pg_client_lib_Bad() {") == [f"N5.3 {lib}:_pg_client_lib_Bad"]
        assert shell(lib, head, "read_cred() {") == [f"N5.3 {lib}:read_cred"]
    directive = ["#!/bin/bash", "# shellcheck shell=sh", "pg_client_lib::x() {"]
    assert shell(lib, *directive) == [f"N5.3 {lib}:pg_client_lib::x"]
    assert shell(lib, "#!/bin/bash", "pg_client_lib::connect() {") == []  # a bash library
    assert shell(lib, "#!/bin/bash", "read_cred() {") == [f"N5.3 {lib}:read_cred"]


# ----- the setup defects -----


@pytest.mark.parametrize(
    ("text", "defect"),
    [
        ("N2.4 scripts/x.sh\n", f"{EXCEPTIONS}:1: a line is"),
        ("N2.4 scripts/x.sh  #   \n", f"{EXCEPTIONS}:1: a line is"),
        ("# c\nN2.4  # no subject\n", f"{EXCEPTIONS}:2: a line is"),
        ("N* scripts/x.sh  # r\n", f"{EXCEPTIONS}:1: the rule N* is not an exact id"),
        ("N2.4.1 scripts/x.sh  # r\n", f"{EXCEPTIONS}:1: the rule N2.4.1 is not an exact id"),
        ("N2.4 *  # r\n", f"{EXCEPTIONS}:1: the subject * is only wildcards"),
        ("N2.4 **  # r\n", f"{EXCEPTIONS}:1: the subject ** is only wildcards"),
        ("N2.4 */*  # r\n", f"{EXCEPTIONS}:1: the subject */* is only wildcards"),
        ("N2.4 **/*.sh:FOO  # r\n", f"{EXCEPTIONS}:1: the subject **/*.sh:FOO names no real place"),
        ("N2.4 *.sh  # r\n", f"{EXCEPTIONS}:1: the subject *.sh names no real place"),
        ("N2.4 */*/x*  # r\n", f"{EXCEPTIONS}:1: the subject */*/x* names no real place"),
        ("N3.3 a.sh:*  # r\n", f"{EXCEPTIONS}:1: the subject a.sh:* names only wildcards"),
    ],
)
def test_an_exceptions_file_defect_fails(tmp_path: Path, text: str, defect: str) -> None:
    root = fixture_tree(tmp_path, text)
    with pytest.raises(pytest.fail.Exception, match=re.escape(defect)):
        run_names(root)


def test_a_subject_that_names_a_real_place_is_valid() -> None:
    for subject in ("charts/*/files/pg-client-lib.sh:x", "Makefile:all", "run_backend.sh", "a/*/b"):
        assert not WILDCARDS_ONLY.match(subject)
        assert not subject_defect(subject)


def test_a_duplicate_exception_fails_naming_both_lines(tmp_path: Path) -> None:
    text = "N2.4 scripts/x.sh  # a\nN2.3 other  # b\nN2.4 scripts/x.sh  # c\n"
    root = fixture_tree(tmp_path, text)
    expected = f"{EXCEPTIONS}:3: duplicate of {EXCEPTIONS}:1"
    with pytest.raises(pytest.fail.Exception, match=re.escape(expected)):
        run_names(root)


def test_a_changed_shared_part_fails_the_copy_check(tmp_path: Path) -> None:
    root = fixture_tree(tmp_path)
    assert copy_defects(root) == []
    path = root / "NAMING.md"
    path.write_text(naming_md().replace("rules\n<!--", "other\n<!--"), encoding="utf-8")
    with pytest.raises(pytest.fail.Exception, match="does not match the checksum"):
        run_names(root)
    path.write_text("no header\n", encoding="utf-8")
    assert "no checksum header" in copy_defects(root)[0]
    path.unlink()
    assert copy_defects(root)[0].startswith("NAMING.md unreadable: ")


def test_a_missing_exceptions_file_fails(tmp_path: Path) -> None:
    root = fixture_tree(tmp_path)
    (root / EXCEPTIONS).unlink()
    with pytest.raises(pytest.fail.Exception, match="missing or unreadable"):
        run_names(root)


def test_tracked_lists_untracked_files_and_skips_ignored_and_deleted_ones(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    for rel in (".gitignore", "kept.sh", "gone.sh", "new.sh", "ignored.txt"):
        (tmp_path / rel).write_text("ignored.txt\n", encoding="utf-8")
    git(tmp_path, "add", ".gitignore", "kept.sh", "gone.sh")
    (tmp_path / "gone.sh").unlink()
    assert tracked(tmp_path) == [".gitignore", "kept.sh", "new.sh"]


def test_a_file_name_that_is_not_utf8_is_a_violation_not_a_crash() -> None:
    assert file_violations("scripts/bad\udcff.sh", set()) == [
        ("N2.4", "scripts/bad\udcff.sh", "a file name is valid UTF-8")
    ]


# ----- N8, N7.3, N11.4 -----


@pytest.mark.parametrize(
    ("rel", "text", "rules"),
    [
        ("pr-title.yml", "name: PR title\non: push\njobs: {a-b: {}}\n", []),
        ("reusable-ci.yml", "name: Reusable CI\non: {workflow_call: {}}\njobs: {}\n", []),
        ("ci.yml", "name: Checks\non: push\njobs: {}\n", ["N8.1"]),
        ("build.yml", "name: Build\non: {workflow_call: {}}\njobs: {}\n", ["N8.1"]),
        ("ci.yml", "name: CI\non: push\njobs: {run_it: {}}\n", ["N8.2"]),
    ],
)
def test_workflow_names_and_job_ids(rel: str, text: str, rules: list[str]) -> None:
    assert [r for r, _, _ in workflow_violations(f".github/workflows/{rel}", text)] == rules


def test_our_labels_go_under_one_prefix() -> None:
    assert label_violations("a.yaml", ["lodestar-platform.github.io/db-client: x"]) == []
    found = label_violations("a.yaml", ["  lodestar.io/team: x", "uses: lodestar-platform/x@y"])
    assert [(r, s) for r, s, _ in found] == [("N7.3", "a.yaml:lodestar.io")]


def test_a_fixture_case_is_pass_or_fail() -> None:
    assert fixture_violations("tests/fixtures/requests/fail-no-limits/a.yaml") == []
    assert fixture_violations("tests/scripts/fixtures/x.sh") == []
    assert fixture_violations("tests/fixtures/ci/a-rule/pass-x/a.yaml") == []
    assert fixture_violations("tests/fixtures/requests/no-limits/a.yaml") == [
        ("N11.4", "tests/fixtures/requests/no-limits", "a case is pass-<case> or fail-<case>")
    ]
