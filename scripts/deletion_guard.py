#!/usr/bin/env python3
"""What does a change delete, and may it?

Usage: deletion_guard.py, with its settings in the environment (.github/actions/check-deletions):
  OLD_SET, NEW_SET    what runs now and what comes: each a folder of rendered manifests, or a file
  APPS                lines `folder=app`; without it the whole set is one app
  DEFAULT_NAMESPACE   for an object that states none
  PROTECTED_LABEL     default lodestar-platform.github.io/protected
  ALLOW_DELETIONS     the reason of an approval
  DECOMMISSION        the apps that may be left without objects: exact names, separated by spaces
  FIRST               true for a first render, which has no old set
Writes verdict, removed and text to GITHUB_OUTPUT and the text to GITHUB_STEP_SUMMARY.
docs/check-deletions.md ("Check what a change deletes") has the rules.

Names are shown with every other character than A-Za-z0-9 . _ - percent-encoded: they come from a
pull request. No other value of an object is shown.

Exit codes: 0 fine or approved, 1 refused or approval missing, 2 can't tell.
"""

from __future__ import annotations

import os
import re
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from render_compare import Unreadable, documents  # noqa: E402

LABEL = "lodestar-platform.github.io/protected"
OPTIONS = "argocd.argoproj.io/sync-options"
KEEP = "helm.sh/resource-policy"
KINDS = frozenset(
    "Namespace PersistentVolumeClaim StatefulSet CustomResourceDefinition Application"
    " AppProject".split()
)
SUFFIXES = (".yaml", ".yml", ".json")
MOST = 10  # objects
SHARE = 4  # one in four of an app's objects
LINES = 60
REASONS = 15  # lines of the text
WIDTH = 100  # of one name


class Refused(Exception):
    pass


@dataclass
class Object:
    app: str
    labels: dict
    notes: dict


def safe(text: str) -> str:
    """A name from the pull request: one word that no log, shell or Markdown reads as more."""
    shown = quote(text.encode("utf-8", "surrogateescape"), safe="/")
    shown = shown.replace("~", "%7E")
    return shown if len(shown) <= WIDTH else shown[:WIDTH] + "..."


def title(key: tuple) -> str:
    group, kind, namespace, name = key
    what = f"{safe(kind)}.{safe(group)}" if group else safe(kind)
    name = safe(name).replace("/", "%2F")
    return f"{safe(namespace)} {what} {name}" if namespace else f"{what} {name}"


def mapping(text: str) -> list[tuple[str, str]]:
    """(folder, app), the longest folder first; "" is the set's root."""
    folders: dict[str, str] = {}
    for line in filter(None, (line.strip() for line in text.splitlines())):
        folder, separator, app = (part.strip() for part in line.partition("="))
        parts = [] if folder == "." else folder.rstrip("/").split("/")
        if (
            not separator
            or not folder
            or any(part in ("", ".", "..") for part in parts)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", app)
            or "/".join(parts) in folders
        ):
            raise Unreadable(f"apps: not a line `folder=app`, or a folder twice: {safe(line)}")
        folders["/".join(parts)] = app
    return sorted(folders.items(), key=lambda pair: -len(pair[0]))


def files(root: Path):
    """(file, its path in the set) of every file; a link in the set or on its way is refused."""
    if os.path.realpath(root) != os.path.abspath(root):
        raise Unreadable(f"{safe(str(root))}: a symlink")
    if root.is_file():
        yield root, ""
        return
    if not root.is_dir():
        raise Unreadable(f"{safe(str(root))}: no such folder or file")

    def fail(error):
        raise error

    for folder, folders, names in os.walk(root, onerror=fail):
        folders.sort()
        for name in sorted(folders + names):
            path = Path(folder, name)
            inside = path.relative_to(root).as_posix()
            if path.is_symlink():
                raise Unreadable(f"{safe(inside)}: a symlink")
            if name in folders:
                continue
            if path.suffix not in SUFFIXES or not path.is_file():
                raise Unreadable(f"{safe(inside)}: not a .yaml, .yml or .json file")
            yield path, inside


def unpacked(document, where: str, depth: int = 0):
    """The objects of a document: itself, or the items of a List."""
    kind = document.get("kind") if isinstance(document, dict) else None
    if not (isinstance(kind, str) and kind):
        raise Unreadable(f"{where} has no kind")
    metadata = document.get("metadata")
    named = isinstance(metadata, dict) and "name" in metadata
    if kind == "List" or (
        kind.endswith("List") and not named and isinstance(document.get("items"), list)
    ):
        items = document.get("items")
        if not isinstance(items, list) or depth > 4:
            raise Unreadable(f"{where} is a List without a list of items, or too deep")
        for item in items:
            yield from unpacked(item, where, depth + 1)
    else:
        yield document


def read(root: Path, apps: list, default: str, side: str) -> tuple[dict, int]:
    """The objects of one set by (group, kind, namespace, name), and how many state no namespace."""
    found: dict[tuple, Object] = {}
    bare = 0
    for file, inside in files(root):
        shown = safe(inside or file.name)
        app = ""
        if apps:
            for folder, name in apps:
                if not folder or inside == folder or inside.startswith(folder + "/"):
                    app = name
                    break
        for number, document in enumerate(documents(file, shown), 1):
            if document is None:
                continue
            where = f"{shown}: document {number} of the {side} set"
            for one in unpacked(document, where):
                metadata = one.get("metadata")
                metadata = metadata if isinstance(metadata, dict) else {}
                if "generateName" in metadata:
                    raise Unreadable(f"{where} has a generateName")
                api, name = one.get("apiVersion"), metadata.get("name")
                namespace = metadata.get("namespace") or ""
                labels = metadata.get("labels") or {}
                notes = metadata.get("annotations") or {}
                if not (isinstance(api, str) and api and isinstance(name, str) and name):
                    raise Unreadable(f"{where} has no apiVersion and metadata.name")
                if not isinstance(namespace, str):
                    raise Unreadable(f"{where} has a namespace that is no text")
                if not (isinstance(labels, dict) and isinstance(notes, dict)):
                    raise Unreadable(f"{where} has labels or annotations that are no map")
                if not all(isinstance(notes.get(key, ""), str) for key in (OPTIONS, KEEP)):
                    raise Unreadable(f"{where} has a protecting annotation that is no text")
                if apps and not app:
                    raise Unreadable(f"{where} belongs to no app of the input apps")
                bare += not namespace
                key = (api.rpartition("/")[0], one["kind"], namespace or default, name)
                if key in found:
                    raise Unreadable(f"{where}: {title(key)} stands twice")
                found[key] = Object(app, labels, notes)
    return found, bare


def options(entry: Object) -> set[str]:
    return {part.strip() for part in entry.notes.get(OPTIONS, "").split(",")}


def kept(entry: Object) -> bool:
    return entry.notes.get(KEEP, "").strip().lower() == "keep"  # as Helm reads it


def lost(before: Object, after: Object, label: str) -> list[str]:
    """The protections that an object which stays does not have any more."""
    found = []
    if label in before.labels and (
        label not in after.labels or str(before.labels[label]) != str(after.labels[label])
    ):
        found.append("the protected label")
    had, has = options(before), options(after)
    for what in ("Prune", "Delete"):
        if f"{what}=false" in had and f"{what}=false" not in has:
            found.append(f"{what}=false")
        elif f"{what}=confirm" in had and not has & {f"{what}=false", f"{what}=confirm"}:
            found.append(f"{what}=confirm")
    if kept(before) and not kept(after):
        found.append("helm.sh/resource-policy keep")
    return found


def judge(old: dict, new: dict, apps: list, label: str, decommission: list[str]):
    """(why it is refused, why it needs an approval, the removed objects)."""
    removed = []  # (rank, key, app, what happened)
    protected = 0
    for key, before in old.items():
        after = new.get(key)
        keep = key[1] in KINDS or label in before.labels
        if after is None:
            protected += keep
            removed.append((0 if keep else 2, key, before.app, "removed (protected)" if keep else
                            "removed"))  # fmt: skip
            continue
        gone = lost(before, after, label)
        if gone:
            removed.append((1, key, before.app, f"protection removed ({', '.join(gone)})"))
        elif before.app != after.app:
            protected += keep
            what = f"removed, moved to app {after.app}"
            removed.append((0 if keep else 2, key, before.app, what))

    refusals, approvals = [], []
    names = sorted({name for _, name in apps}) or [""]
    emptied = []
    for name in names:
        total = sum(entry.app == name for entry in old.values())
        gone = sum(app == name for _, _, app, _ in removed)
        if total and not any(entry.app == name for entry in new.values()):
            emptied.append(name)
        if gone * SHARE > total:
            of = f"the app {name}" if name else "the app (the whole set)"
            approvals.append(f"more than 25% of {of}: {gone} of {total} objects")
    for name in emptied:
        if name and name not in decommission:
            refusals.append(f"the app {name} has no object left")
    if not new and not (decommission and set(emptied) == set(decommission)):
        refusals.insert(0, "the new set is empty")
    for name in decommission:
        if name not in emptied:
            refusals.append(f"decommission names {safe(name)}, which is no emptied app")
    if len(removed) > MOST:
        approvals.insert(0, f"more than 10 objects: {len(removed)}")
    if unprotected := sum(rank == 1 for rank, *_ in removed):
        approvals.insert(0, f"protection removed: {unprotected}")
    if protected:
        approvals.insert(0, f"protected objects removed: {protected}")
    return refusals, approvals, sorted(removed)


def shortened(lines: list[str], limit: int) -> list[str]:
    if len(lines) <= limit:
        return lines
    return [*lines[: limit - 1], f"  and {len(lines) - limit + 1} more"]


def check(env: dict) -> tuple[str, int | None, list[str]]:
    """(verdict, how many are removed, the text)."""
    first = env.get("FIRST") or "false"
    if first not in ("true", "false"):
        raise Unreadable("first: true or false")
    reason = env.get("ALLOW_DELETIONS", "")
    if reason and not (reason.isprintable() and 10 <= len(reason.strip()) and len(reason) <= 200):
        raise Unreadable("allow-deletions: a reason of 10 to 200 printable characters, one line")
    label = env.get("PROTECTED_LABEL", LABEL)
    if not label:
        raise Unreadable("protected-label: empty")
    default = env.get("DEFAULT_NAMESPACE", "")
    if default and not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", default):
        raise Unreadable("default-namespace: not the name of a namespace")
    apps = mapping(env.get("APPS", ""))
    decommission = env.get("DECOMMISSION", "").split()
    if len(set(decommission)) != len(decommission):
        raise Unreadable("decommission: a name twice")
    old_set, new_set = env.get("OLD_SET", ""), env.get("NEW_SET", "")
    if not new_set:
        raise Unreadable("new: not given")

    new, new_bare = read(Path(new_set), apps, default, "new")
    old, old_bare = {}, 0
    if first == "true":
        if old_set and os.path.lexists(old_set):
            raise Refused("first: true, but the old set is there")
    else:
        if not old_set:
            raise Unreadable("old: not given (a first render says first: true)")
        old, old_bare = read(Path(old_set), apps, default, "old")
        if not old:
            raise Unreadable("the old set holds no object (a first render says first: true)")

    refusals, approvals, removed = judge(old, new, apps, label, decommission)
    if refusals:
        verdict = "refused"
    elif not approvals:
        verdict = "fine"
    else:
        verdict = "approved" if reason else "approval-missing"

    head = [f"deletion guard: {verdict}", f"removed: {len(removed)} of {len(old)} objects"]
    if decommission:
        head.append("decommission: " + " ".join(safe(name) for name in decommission))
    if reason:
        # The approver's own words; `##[` is read as a command anywhere in a line of the log.
        head.append("reason: " + reason.replace("`", "'").replace("##[", "# #["))
    for side, count in (("old", old_bare), ("new", new_bare)):
        if count:
            objects = "1 object" if count == 1 else f"{count} objects"
            verb = "states" if count == 1 else "state"
            read_as = safe(default) if default else "none (no default-namespace)"
            head.append(f"{objects} in the {side} set {verb} no namespace: read as {read_as}")
    why = [f"refused: {line}" for line in refusals]
    why += [f"needs approval: {line}" for line in approvals]
    head += shortened(why, REASONS)
    listed = [
        f"  {what}: {title(key)}" + (f" [app {app}]" if app else "")
        for _, key, app, what in removed
    ]
    return verdict, len(removed), head + shortened(listed, LINES - len(head))


def report(verdict: str, removed: int | None, lines: list[str]) -> None:
    text = "\n".join(lines)
    print(text)
    if path := os.environ.get("GITHUB_OUTPUT"):
        end = f"end-{uuid.uuid4().hex}"
        count = "" if removed is None else removed
        with open(path, "a", encoding="utf-8") as out:
            out.write(f"verdict={verdict}\nremoved={count}\ntext<<{end}\n{text}\n{end}\n")
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as out:
            out.write(f"```text\n{text}\n```\n")


def main() -> int:
    try:
        verdict, removed, lines = check(dict(os.environ))
    except Refused as error:
        verdict, removed = "refused", None
        lines = ["deletion guard: refused", f"refused: {error}"]
    except Exception as error:  # whatever goes wrong: can't tell is no
        verdict, removed = "cannot-tell", None
        # Unreadable's text is made of safe names; another error's text may quote the input.
        why = str(error) if isinstance(error, Unreadable) else type(error).__name__
        lines = ["deletion guard: cannot tell", why]
    report(verdict, removed, lines)
    return {"fine": 0, "approved": 0, "cannot-tell": 2}.get(verdict, 1)


if __name__ == "__main__":
    sys.exit(main())
