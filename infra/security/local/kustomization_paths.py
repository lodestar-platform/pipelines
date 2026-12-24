#!/usr/bin/env python3
"""Refuse a kustomization that could load anything but a file of the project.

  kustomization_paths.py PROJECT

scan-k8s.sh calls it before Kubescape. Kustomize takes a git address or a URL wherever it takes a
path, asks a host before it looks at a local folder of the same name, and reads keys without regard
to case. So every key must be known here, and every path must be a plain relative one, of a file or
folder of the project outside node_modules and .git.

Needs yq on PATH. Exit codes: 0 nothing refused; 1 refused, the reason is on stdout (not cleaned
for a log); 2 misuse.
"""

import json
import os
import subprocess
import sys

NAMES = {"kustomization.yaml", "kustomization.yml", "Kustomization"}
# Not scanned, so a kustomization in there is not checked either.
LEFT_OUT = {"node_modules", ".git"}

# The keys of a kustomization, casefolded. PATHS: a list of paths. PLUGINS: paths, or the text of a
# plugin's configuration. PATCHES: entries with a `path`, or paths and the text of patches.
PATHS = set("resources bases components crds configurations".split())
PLUGINS = set("generators transformers validators".split())
PATCHES = set("patches patchesjson6902 patchesstrategicmerge replacements".split())
GENERATORS = set("configmapgenerator secretgenerator openapi".split())
HELM = set("helmcharts helmglobals helmchartinflationgenerator".split())
NO_PATHS = set(
    "apiversion kind metadata nameprefix namesuffix namespace commonlabels labels "
    "commonannotations images "
    "imagetags replicas vars sortoptions generatoroptions buildmetadata inventory".split()
)
# The keys below them that Kustomize loads from.
FILES = {"file", "files"}  # in a generator also NAME=PATH
LOADS = FILES | set(
    "path paths env envs valuesfile additionalvaluesfiles charthome confighome".split()
)
# Stops at what yq prints otherwise than Kustomize reads it: a !!binary value (yq leaves its base64)
# and a merge key (yq lets it win over a key that is there).
YQ = (
    'with(select([... | select(tag == "!!binary" or tag == "!!merge" or . == "<<")] | length > 0);'
    ' error("refused"))'
)


class Refused(Exception):
    pass


def pairs(items):
    """A mapping with casefolded keys: Go takes Resources and re\u017fources for resources."""
    folded = {}
    for key, value in items:
        key = key.casefold()
        if key in folded:
            raise Refused(f"the key {key} is given twice")
        folded[key] = value
    return folded


def parse(text):
    """The YAML documents of TEXT."""
    command = ["yq", "-o=json", "-I=0", YQ]
    done = subprocess.run(command, input=text, capture_output=True, check=False)
    if done.returncode:
        raise Refused("it cannot be read, or has a merge key (<<) or a !!binary value")
    try:
        return [json.loads(line, object_pairs_hook=pairs) for line in done.stdout.splitlines()]
    except (ValueError, RecursionError):
        raise Refused("it cannot be read") from None


def plain(value, folder):
    """VALUE is a plain relative path, by its form."""
    if not isinstance(value, str):
        raise Refused(f"{value} is no path")
    parts = value.split("/")
    if (
        not value
        or value != value.strip()
        or not value.isprintable()
        or any(sign in value for sign in (":", "?", "//", "\\"))
        or value.startswith("/")
        or any(part == "_git" or part.casefold().endswith(".git") for part in parts)
    ):
        raise Refused(f"{value} is not a plain relative path")
    # github.com/o/r is an address, also when there is such a folder
    if "." in parts[0].strip(".") and not os.path.isfile(os.path.join(folder, parts[0])):
        raise Refused(f"{value} begins like a host name, or is no file; a folder is ./{value}")
    return value


def inside(value, folder, root, missing_ok=False):
    """VALUE is a file or folder of the project that the scan does not leave out."""
    joined = os.path.join(folder, plain(value, folder))
    real = os.path.realpath(joined)
    # Kustomize takes link/.. out of the text before it follows the link; the system follows it first
    if real != os.path.realpath(os.path.normpath(joined)):
        raise Refused(f"{value} goes through a link and back")
    if real != root and not real.startswith(root.rstrip("/") + "/"):
        raise Refused(f"{value} is outside the project")
    if LEFT_OUT & {*value.split("/"), *os.path.relpath(real, root).split("/")}:
        raise Refused(f"{value} is in a folder that is not scanned")
    if not missing_ok and not os.path.exists(real):
        raise Refused(f"{value} is no file of the project")
    return real


def values(node):
    if node is None:
        return []
    return node if isinstance(node, list) else [node]


def loads(node, check):
    """CHECK every value that Kustomize loads from, anywhere below NODE."""
    if isinstance(node, list):
        for item in node:
            loads(item, check)
    elif isinstance(node, dict):
        for key, value in node.items():
            if key == "repo" and value:
                raise Refused("it takes a Helm chart from a repository")
            if key in LOADS:
                for item in values(value):
                    named = key in FILES and isinstance(item, str)
                    check(item.split("=", 1)[-1] if named else item)
            elif key != "valuesinline":
                loads(value, check)


def is_text(item):
    """ITEM is a configuration or a patch written in place, not the path of one."""
    return isinstance(item, str) and ("\n" in item.strip() or item.lstrip().startswith("{"))


def inline(text, folder):
    """The documents of TEXT. Kustomize tries a text it cannot use as a path, so it may not be one."""
    documents = [document for document in parse(text.encode()) if document is not None]
    if not documents or not all(isinstance(document, dict) for document in documents):
        raise Refused("a text in place of a path is no mapping")
    if os.path.lexists(os.path.normpath(os.path.join(folder, text))):
        raise Refused("a text in place of a path is a path too")
    return documents


def check_plugin(item, folder, root):
    """A file with a built-in plugin's configuration, or its text: the plugin loads files too."""
    if is_text(item):
        documents = inline(item, folder)
    else:
        path = inside(item, folder, root)
        if os.path.isdir(path):  # its files are plugins too, and nothing here reads them
            raise Refused(f"{item} is a folder: name the plugin's file")
        with open(path, "rb") as handle:
            documents = parse(handle.read())
    # `path` is also the place of a field in an object, so it need not be there
    loads(documents, lambda value: inside(value, folder, root, missing_ok=True))


def check(path, root):
    folder = os.path.dirname(path)
    if os.path.islink(path):
        raise Refused("it is a link")
    with open(path, "rb") as handle:
        documents = parse(handle.read())
    if len(documents) != 1 or not isinstance(documents[0], dict | None):
        raise Refused("it is not one mapping")
    for key, value in (documents[0] or {}).items():
        if key in PATHS:
            for item in values(value):
                inside(item, folder, root)
        elif key in PLUGINS:
            for item in values(value):
                check_plugin(item, folder, root)
        elif key in PATCHES:
            for item in values(value):
                if is_text(item):
                    inline(item, folder)
                elif isinstance(item, str):
                    inside(item, folder, root)
                elif isinstance(item, dict) and item.get("path"):
                    inside(item["path"], folder, root)
        elif key in HELM:
            raise Refused(f"{key} runs helm, and this scan runs no program for a file of the project")
        elif key in GENERATORS:
            loads(value, lambda item: inside(item, folder, root))
        elif key not in NO_PATHS:
            raise Refused(f"the key {key} is not known here")


def main(argv):
    if len(argv) != 2 or not os.path.isdir(argv[1]):
        print(__doc__, file=sys.stderr)
        return 2
    root = os.path.realpath(argv[1])

    def stop(error):
        raise error

    for at, folders, names in os.walk(root, onerror=stop):
        folders[:] = sorted(set(folders) - LEFT_OUT)
        found = sorted(NAMES & {*names})
        if len(found) > 1:  # Kustomize refuses the folder, and Kubescape then leaves it out in silence
            print(f"{os.path.relpath(at, root)}: it holds {' and '.join(found)}")
            return 1
        for name in found:
            path = os.path.join(at, name)
            try:
                check(path, root)
            except (Refused, OSError) as error:
                why = error if isinstance(error, Refused) else "it cannot be read"
                print(f"{os.path.relpath(path, root)}: {why}")
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
