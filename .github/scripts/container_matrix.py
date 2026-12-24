#!/usr/bin/env python3
"""Render the image manifest into a build or deploy matrix and the version outputs.

Version policy: the committed ``VERSION`` file (``0.0.0`` when absent) is the baseline; a ``v*``
Git tag overrides it (channel ``prod``). On ``main`` the channel is ``main``; on any other branch
(or a pull request or dispatch ref) it is the sanitised ref name, at most 20 characters. The image
tag is ``{version}-{channel}-{short_sha}``. ``immutable`` is ``true`` exactly for ``v*`` tags, and
``prerelease`` exactly for a ``v*`` tag with a SemVer pre-release suffix (``-<pre>`` after the core;
build metadata alone is not one): it deploys to dev and qa, never production, and its release is
marked a pre-release.

Platforms: each image lists the platforms it supports and the manifest's ``runners`` map names the
native runner of each platform. ``BUILD_ARM64=true`` builds every listed platform; anything else
builds ``linux/amd64`` only. ``--matrix`` also writes ``platform_matrix``, one entry per
(image, platform) with its ``platform``, ``runner`` and ``slug``, and ``arm64``
(``true`` only when an arm64 leg is rendered).

Ref name, ref type and SHA come from ``GITHUB_REF_NAME``, ``GITHUB_REF_TYPE`` and ``GITHUB_SHA``;
``${OWNER}`` and ``${REPO}`` in a repository come from ``GITHUB_REPOSITORY_OWNER`` and
``GITHUB_REPOSITORY``, lowercased. Bad input exits 2 with a message, never a traceback.

The project is ``--root`` (default: ``PROJECT_ROOT``, else the current folder). A pull request
controls its manifest, so every name, path, build argument and tag is checked here, and a path that
leads out of the project, links included, fails. ``--config`` as an absolute path is the caller's
own file. ``HEALTHCHECK_EXEMPT_IDS`` (set by the caller, default none) names the image ids that may
set ``healthcheck_exempt``. A missing manifest or an empty ``images`` list fails, unless
``--no-images`` states that the project has none. A Dockerfile is a regular file that git tracks at
that path, and a context an existing folder. A matrix holds only the runners of ``ALLOWED_RUNNERS``
(default ``ubuntu-24.04 ubuntu-24.04-arm``) and repositories under ``ALLOWED_REPOSITORY_PREFIX``
(default ``ghcr.io/<owner>/``). ``--dump`` prints the checked images as JSON; ``--entry`` checks the
dockerfile, context and build_args of one matrix entry.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, NoReturn

import yaml

TOP_KEYS = {"schema_version", "version", "runners", "images"}
DEFAULT_PLATFORM = "linux/amd64"
PLATFORMS = ("linux/amd64", "linux/arm64")
DEFAULT_RUNNERS = "ubuntu-24.04 ubuntu-24.04-arm"
IMAGE_KEYS = {
    "id",
    "repository",
    "dockerfile",
    "context",
    "dockerfile_context",
    "build_args",
    "platforms",
    # Read by scripts/ci/image-checks.sh, not rendered into the matrix.
    "distroless",
    "run_env",
    "run_args",
    "healthcheck_exempt",
}
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]*")
# A relative path without a colon (docker reads a URL as a remote context) and no leading "-".
PATH_RE = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_./@+-]*")
# The names verify-base-images.sh reads: another name would be built with its base images unchecked.
DOCKERFILE_RE = re.compile(r"(?:(?:Docker|Container)file(?:\..*)?|[^/]*\.[Dd]ockerfile)")
NOT_DOCKERFILE_RE = re.compile(r"\.(?:md|markdown|txt|rst|adoc)$")
ARG_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
REPOSITORY_RE = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*")
# Build arguments that choose what a FROM names, or which image reads the Dockerfile.
RESERVED_ARG_RE = re.compile(r"(?i)(?:BUILDKIT_|TARGET).*|BUILD(?:PLATFORM|OS|ARCH|VARIANT)")
IMAGE_TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
VERSION_RE = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
TAG_RE = re.compile(r"v(\d+\.\d+\.\d+(?P<pre>-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)")
SHA_RE = re.compile(r"[0-9a-f]{7,64}")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]*")
PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
MAX_CHANNEL = 20


class InputError(Exception):
    """Bad input; reported as a message and exit status 2."""


def env(name: str) -> str:
    """Return a required environment variable."""
    value = os.environ.get(name, "")
    if not value:
        msg = f"{name} is not set"
        raise InputError(msg)
    return value


def inside(root: Path, path: Path, what: str) -> None:
    """Refuse a path that leads out of the project, links included."""
    try:
        real = path.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        msg = f"{what} cannot be resolved"
        raise InputError(msg) from exc
    if not real.is_relative_to(root.resolve()):
        msg = f"{what} leads out of the project"
        raise InputError(msg)


def check_path(root: Path, value: Any, what: str) -> None:  # noqa: ANN401
    """One relative path of the project."""
    if not isinstance(value, str) or not PATH_RE.fullmatch(value) or ".." in value.split("/"):
        msg = f"manifest: {what} {value!r} must be a relative path inside the project"
        raise InputError(msg)
    inside(root, root / value, f"manifest: {what} {value!r}")


def check_context(root: Path, value: Any, what: str) -> None:  # noqa: ANN401
    """A context is a folder that is there: docker takes another word, like a host, as remote."""
    check_path(root, value, what)
    if not (root / value).is_dir():
        msg = f"manifest: {what} {value!r} must be an existing folder of the project"
        raise InputError(msg)


def check_tracked(root: Path, value: str, what: str) -> None:
    """A regular file that git tracks at this very path: the one the base image check reads.

    That refuses a linked folder, a submodule, and a missing file that buildx would replace by its
    lower-case name.
    """
    msg = f"manifest: {what} {value!r} must be a regular file that git tracks at that path"
    try:
        if not stat.S_ISREG((root / value).lstat().st_mode):
            raise InputError(msg)
        git = ["git", "--literal-pathspecs", "-C", str(root), "ls-files", "-z", "--error-unmatch"]
        proc = subprocess.run([*git, "--", value], capture_output=True, check=False)
    except OSError as exc:
        raise InputError(msg) from exc
    if proc.returncode != 0 or proc.stdout != os.fsencode(value) + b"\0":
        raise InputError(msg)


def string_map(value: Any, what: str, key_re: re.Pattern[str]) -> None:  # noqa: ANN401
    """A mapping of names to one-line strings."""
    if not isinstance(value, dict) or not all(
        isinstance(k, str)
        and key_re.fullmatch(k)
        and isinstance(v, str)
        and not CONTROL_RE.search(v)
        for k, v in value.items()
    ):
        msg = f"manifest: {what} must map names to one-line strings"
        raise InputError(msg)


def check_build(root: Path, image: dict[str, Any], name: str) -> None:
    """Check what reaches `docker buildx build`: dockerfile, context and build_args."""
    dockerfile = image.get("dockerfile")
    check_path(root, dockerfile, f"dockerfile of {name}")
    parts = str(dockerfile).split("/")
    if (
        not DOCKERFILE_RE.fullmatch(parts[-1])
        or NOT_DOCKERFILE_RE.search(parts[-1])
        or "tests" in parts[:-1]
    ):
        msg = (
            f"manifest: dockerfile of {name} must be named like a Dockerfile or Containerfile, "
            "outside tests/ (the base image check reads only those)"
        )
        raise InputError(msg)
    check_tracked(root, str(dockerfile), f"dockerfile of {name}")
    for key in ("context", "dockerfile_context"):
        if key in image:
            check_context(root, image[key], f"{key} of {name}")
    args = image.get("build_args") or {}
    string_map(args, f"build_args of {name}", ARG_RE)
    if bad := [a for a in args if RESERVED_ARG_RE.fullmatch(a)]:
        msg = f"manifest: build_args of {name} may not set {bad[0]}"
        raise InputError(msg)


def read_baseline(root: Path) -> str:
    """Return the baseline version from the VERSION file (0.0.0 when absent)."""
    path = root / "VERSION"
    inside(root, path, "VERSION")
    if not path.is_file():
        return "0.0.0"
    text = path.read_text(encoding="utf-8")
    first = text.split("\n", 1)[0].strip()
    if text.strip() != first or not VERSION_RE.fullmatch(first):
        msg = f"VERSION must hold one version like 1.2.3 (got {text!r})"
        raise InputError(msg)
    return first


def compute_version(root: Path) -> dict[str, str]:
    """Apply the version and channel policy to the GitHub ref environment."""
    ref_name, ref_type, sha = env("GITHUB_REF_NAME"), env("GITHUB_REF_TYPE"), env("GITHUB_SHA")
    if ref_type not in ("branch", "tag"):
        msg = f"GITHUB_REF_TYPE must be branch or tag (got {ref_type!r})"
        raise InputError(msg)
    if not SHA_RE.fullmatch(sha):
        msg = "GITHUB_SHA must be a lowercase hex commit id"
        raise InputError(msg)
    baseline = read_baseline(root)
    immutable = ref_type == "tag"
    prerelease = False
    if immutable:
        match = TAG_RE.fullmatch(ref_name)
        if not match:
            msg = f"tag {ref_name!r} does not match v<major>.<minor>.<patch>[-pre][+build]"
            raise InputError(msg)
        version, channel = match[1], "prod"
        prerelease = match["pre"] is not None
    elif ref_name == "main":
        version, channel = baseline, "main"
    else:
        version = baseline
        channel = re.sub(r"[^A-Za-z0-9_.-]", "-", ref_name)[:MAX_CHANNEL] or "branch"
    version = version.replace("+", "-")  # Docker-tag safe
    image_tag = f"{version}-{channel}-{sha[:7]}"
    if not IMAGE_TAG_RE.fullmatch(image_tag):
        msg = f"{image_tag!r} is not a valid image tag (at most 128 characters)"
        raise InputError(msg)
    return {
        "version": version,
        "channel": channel,
        "image_tag": image_tag,
        "immutable": "true" if immutable else "false",
        "prerelease": "true" if prerelease else "false",
    }


def format_outputs(values: dict[str, str]) -> str:
    """Render ``name=value`` lines, refusing values that could inject extra outputs."""
    for name, value in values.items():
        if "\n" in value or "\r" in value:
            msg = f"output {name} contains a newline"
            raise InputError(msg)
    return "".join(f"{k}={v}\n" for k, v in values.items())


# The only `docker run` arguments the health-check container may get: each one narrows it. Anything
# else (a port, a mount, a privilege, another image) is refused: the release job's host holds a
# registry login.
RUN_FLAGS_ALONE = ("--read-only", "--init")
RUN_FLAGS_VALUE = ("--tmpfs", "--cap-drop", "--memory", "--cpus", "--shm-size", "--pids-limit")


def refused_run_arg(args: list[str]) -> str | None:
    """The first argument that is not allowed, or None."""
    rest = list(args)
    while rest:
        arg = rest.pop(0)
        name, equals, _ = arg.partition("=")
        if CONTROL_RE.search(arg):
            return arg
        if name in RUN_FLAGS_ALONE and not equals:
            continue
        if name not in RUN_FLAGS_VALUE:
            return arg
        if equals:
            if not arg.partition("=")[2]:
                return arg
            continue
        # image-checks.sh reads one argument a line and skips empty ones.
        if not rest or not rest[0] or rest[0].startswith("-") or CONTROL_RE.search(rest[0]):
            return arg
        rest.pop(0)
    return None


def exempt_ids() -> list[str]:
    """The image ids the caller lets skip the HEALTHCHECK run."""
    return os.environ.get("HEALTHCHECK_EXEMPT_IDS", "").replace(",", " ").split()


def check_image_checks_settings(image: dict[str, Any]) -> None:
    """Validate the keys scripts/ci/image-checks.sh reads.

    distroless, run_env, run_args and healthcheck_exempt (why an image declares no HEALTHCHECK).
    """
    string_map(image.get("run_env") or {}, f"run_env of {image['id']!r}", ARG_RE)
    run_args = image.get("run_args") or []
    if not isinstance(run_args, list) or not all(isinstance(a, str) for a in run_args):
        msg = f"manifest: run_args of {image['id']!r} must be a list of strings"
        raise InputError(msg)
    if (bad := refused_run_arg(run_args)) is not None:
        allowed = ", ".join(RUN_FLAGS_ALONE + RUN_FLAGS_VALUE)
        msg = f"manifest: run_args of {image['id']!r} may not hold {bad!r} (only {allowed})"
        raise InputError(msg)
    exempt = image.get("healthcheck_exempt", "reason")
    if not isinstance(exempt, str) or not exempt.strip() or CONTROL_RE.search(exempt):
        msg = f"manifest: healthcheck_exempt of {image['id']!r} must be a non-empty reason"
        raise InputError(msg)
    if "healthcheck_exempt" in image and image["id"] not in exempt_ids():
        allowed = ", ".join(exempt_ids()) or "none (HEALTHCHECK_EXEMPT_IDS)"
        msg = f"manifest: healthcheck_exempt is allowed only for {allowed}, not {image['id']!r}"
        raise InputError(msg)
    if not isinstance(image.get("distroless", False), bool):
        msg = f"manifest: distroless of {image['id']!r} must be true or false"
        raise InputError(msg)


def check_image(root: Path, image: Any, seen: set[str]) -> None:  # noqa: ANN401
    """Validate one manifest image entry and record its id in ``seen``."""
    if not isinstance(image, dict):
        msg = "manifest: each image must be a mapping"
        raise InputError(msg)
    if unknown := set(image) - IMAGE_KEYS:
        msg = f"manifest: unknown image key {min(unknown, key=repr)!r}"
        raise InputError(msg)
    for key in ("id", "repository", "dockerfile"):
        if not isinstance(image.get(key), str) or not image[key]:
            msg = f"manifest: image needs a non-empty string {key!r}"
            raise InputError(msg)
    if not ID_RE.fullmatch(image["id"]):
        msg = f"manifest: id {image['id']!r} must match [a-z0-9-]+"
        raise InputError(msg)
    if image["id"] in seen:
        msg = f"manifest: duplicate id {image['id']!r}"
        raise InputError(msg)
    seen.add(image["id"])
    check_build(root, image, repr(image["id"]))
    check_platforms(image)
    check_image_checks_settings(image)


def check_platforms(image: dict[str, Any]) -> None:
    """Validate the optional platforms list of an image (default: linux/amd64 only)."""
    platforms = image.get("platforms", [DEFAULT_PLATFORM])
    if (
        not isinstance(platforms, list)
        or not platforms
        or not all(isinstance(p, str) and p in PLATFORMS for p in platforms)
        or len(set(platforms)) != len(platforms)
    ):
        allowed = ", ".join(PLATFORMS)
        msg = f"manifest: platforms of {image['id']!r} must be a list, each once, of {allowed}"
        raise InputError(msg)


def load_runners(data: dict[str, Any], images: list[dict[str, Any]]) -> dict[str, str]:
    """Return the platform-to-runner map; every platform an image lists needs a runner."""
    runners = data.get("runners")
    if not isinstance(runners, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and v for k, v in runners.items()
    ):
        msg = "manifest: runners must map each platform to its native runner"
        raise InputError(msg)
    allowed = (os.environ.get("ALLOWED_RUNNERS") or DEFAULT_RUNNERS).replace(",", " ").split()
    if bad := [v for v in runners.values() if v not in allowed]:
        msg = f"manifest: runner {bad[0]!r} is not allowed (ALLOWED_RUNNERS: {' '.join(allowed)})"
        raise InputError(msg)
    for image in images:
        for platform in image.get("platforms", [DEFAULT_PLATFORM]):
            if platform not in runners:
                msg = f"manifest: no runner for {platform!r} (image {image['id']!r}); add a runner"
                raise InputError(msg)
    return runners


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses a key given twice: readers disagree on which one counts."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[tuple[str, str]] = set()
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.tag == "tag:yaml.org,2002:merge":
                continue
            if (key.tag, key.value) in seen:
                msg = f"manifest: duplicate key at line {key.start_mark.line + 1}"
                raise InputError(msg)
            seen.add((key.tag, key.value))
        return super().construct_mapping(node, deep=deep)


def parse_yaml(path: Path) -> Any:  # noqa: ANN401
    """The manifest's data. An error names the problem and the line, never the text of the file."""
    try:
        text = path.read_text(encoding="utf-8")
        return yaml.load(text, Loader=UniqueKeyLoader)  # noqa: S506 (a SafeLoader)
    except yaml.MarkedYAMLError as exc:
        # The problem may quote the file (an alias, a tag): cut it at the first quote.
        problem = re.split("['\"]", exc.problem or "cannot be parsed")[0].strip()
        mark = exc.problem_mark or exc.context_mark
        line = f" at line {mark.line + 1}" if mark else ""
        msg = f"manifest is not valid YAML: {problem}{line}"
        raise InputError(msg) from exc
    except yaml.reader.ReaderError as exc:
        line = text.count("\n", 0, exc.position) + 1
        msg = f"manifest is not valid YAML: a character that is not allowed at line {line}"
        raise InputError(msg) from exc
    except (yaml.YAMLError, ValueError, TypeError, RecursionError) as exc:
        msg = "manifest is not valid YAML: it cannot be read"
        raise InputError(msg) from exc


def load_manifest(
    root: Path, config: str, *, no_images: bool = False
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, str]]:
    """Load and validate the manifest, returning it, its image entries and the runners map."""
    path = root / config
    if not Path(config).is_absolute():
        inside(root, path, f"manifest {config}")
    if no_images and not path.exists():
        return {"images": []}, [], {}
    if not path.is_file():
        msg = f"manifest {path} not found (container-images.yml)"
        raise InputError(msg)
    data = parse_yaml(path)
    if not isinstance(data, dict):
        msg = "manifest must be a mapping"
        raise InputError(msg)
    if unknown := set(data) - TOP_KEYS:
        msg = f"manifest: unknown key {min(unknown, key=repr)!r}"
        raise InputError(msg)
    images = data.get("images")
    if no_images:
        if images not in (None, []):
            msg = "--no-images was given, but the manifest lists images"
            raise InputError(msg)
        return data, [], {}
    if not isinstance(images, list) or not images:
        msg = "manifest: images must be a non-empty list"
        raise InputError(msg)
    seen: set[str] = set()
    for image in images:
        check_image(root, image, seen)
    return data, images, load_runners(data, images)


def repo_parts() -> tuple[str, str]:
    """Return the lowercased owner and repository name for GHCR."""
    owner = env("GITHUB_REPOSITORY_OWNER").lower()
    full = env("GITHUB_REPOSITORY")
    repo = full.split("/", 1)[1].lower() if "/" in full else ""
    for label, value in (("GITHUB_REPOSITORY_OWNER", owner), ("GITHUB_REPOSITORY", repo)):
        if not NAME_RE.fullmatch(value):
            msg = f"{label} does not give a valid name (got {value!r})"
            raise InputError(msg)
    return owner, repo


def expand(value: str, ctx: dict[str, str]) -> str:
    """Substitute ``${NAME}`` placeholders; an unknown name is an error."""

    def sub(match: re.Match[str]) -> str:
        if match[1] not in ctx:
            msg = f"manifest: unknown placeholder ${{{match[1]}}}"
            raise InputError(msg)
        return ctx[match[1]]

    return PLACEHOLDER_RE.sub(sub, value)


def selected_platforms(image: dict[str, Any], *, arm64: bool) -> list[str]:
    """The image's platforms to build: all of them with arm64 on, else linux/amd64 only."""
    listed = image.get("platforms", [DEFAULT_PLATFORM])
    chosen = listed if arm64 else [p for p in listed if p == DEFAULT_PLATFORM]
    if not chosen:
        msg = f"image {image['id']!r} lists no {DEFAULT_PLATFORM}, so BUILD_ARM64 must be true"
        raise InputError(msg)
    return chosen


def render(
    images: list[dict[str, Any]], ctx: dict[str, str], *, arm64: bool = False
) -> list[dict[str, Any]]:
    """Return the matrix entries with placeholders expanded."""
    prefix = os.environ.get("ALLOWED_REPOSITORY_PREFIX") or f"ghcr.io/{ctx['OWNER']}/"
    prefix = prefix.rstrip("/") + "/"
    for i in images:
        repository = expand(i["repository"], ctx)
        if not REPOSITORY_RE.fullmatch(repository) or not repository.startswith(prefix):
            msg = f"manifest: repository of {i['id']!r} must be an image name under {prefix}"
            raise InputError(msg)
    return [
        {
            "id": i["id"],
            "repository": expand(i["repository"], ctx),
            "dockerfile": i["dockerfile"],
            "context": i.get("context", "."),
            "build_args": {k: expand(v, ctx) for k, v in (i.get("build_args") or {}).items()},
            "platforms": selected_platforms(i, arm64=arm64),
        }
        for i in images
    ]


def per_platform(entries: list[dict[str, Any]], runners: dict[str, str]) -> list[dict[str, Any]]:
    """One entry per (image, platform) with its native runner and a name-safe slug."""
    return [
        {
            **{k: v for k, v in e.items() if k != "platforms"},
            "platform": p,
            "runner": runners[p],
            "slug": p.replace("/", "-"),
        }
        for e in entries
        for p in e["platforms"]
    ]


def select(entries: list[dict[str, Any]], raw: str) -> list[dict[str, Any]]:
    """Limit entries to the comma-separated ids in ``raw``."""
    wanted = [s.strip() for s in raw.split(",") if s.strip()]
    if not wanted:
        msg = "--select is empty"
        raise InputError(msg)
    by_id = {e["id"]: e for e in entries}
    if unknown := [w for w in wanted if w not in by_id]:
        msg = f"unknown image id {unknown[0]!r} (known: {', '.join(by_id)})"
        raise InputError(msg)
    return [by_id[w] for w in dict.fromkeys(wanted)]


def run(args: argparse.Namespace) -> None:
    """Execute the requested mode."""
    root = Path(args.root)
    if not root.is_dir():
        msg = f"PROJECT_ROOT is not a folder: {args.root}"
        raise InputError(msg)
    if args.entry is not None:
        try:
            entry = json.loads(args.entry)
        except ValueError as exc:
            msg = "the matrix entry is not JSON"
            raise InputError(msg) from exc
        if not isinstance(entry, dict):
            msg = "the matrix entry is not a JSON object"
            raise InputError(msg)
        check_build(root, entry, "the matrix entry")
        return
    data, images, runners = load_manifest(root, args.config, no_images=args.no_images)
    if args.dump:
        sys.stdout.write(json.dumps({"images": images}) + "\n")
        return
    owner, repo = repo_parts()
    values = compute_version(root)
    arm64 = os.environ.get("BUILD_ARM64", "") == "true"
    entries = render(
        images, {"OWNER": owner, "REPO": repo, "VERSION": values["version"]}, arm64=arm64
    )
    if args.deploy_matrix:
        entries = select(entries, args.select)
    text = json.dumps({"include": entries}, separators=(",", ":")) + "\n"
    if args.matrix:
        platform_matrix = json.dumps(
            {"include": per_platform(entries, runners)}, separators=(",", ":")
        )
        out = format_outputs(
            {
                **values,
                "platform_matrix": platform_matrix,
                "arm64": str(
                    any(p.endswith("/arm64") for e in entries for p in e["platforms"])
                ).lower(),
            }
        )
        target = os.environ.get("GITHUB_OUTPUT")
        if target:
            with Path(target).open("a", encoding="utf-8") as fh:
                fh.write(out)
        else:
            text += out
    sys.stdout.write(text)


def fail(message: str) -> NoReturn:
    """Report bad input and exit 2."""
    sys.stderr.write(f"container_matrix: error: {message}\n")
    sys.exit(2)


def main() -> None:
    """Parse arguments and run."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--matrix", action="store_true", help="build matrix and version outputs")
    mode.add_argument("--deploy-matrix", action="store_true", help="matrix limited by --select")
    mode.add_argument("--dump", action="store_true", help="check the manifest, print its images")
    mode.add_argument("--entry", help="check one matrix entry (JSON)")
    parser.add_argument("--no-images", action="store_true", help="the project has no images")
    parser.add_argument("--select", help="comma-separated image ids (with --deploy-matrix)")
    parser.add_argument("--config", default=".github/container-images.yml")
    parser.add_argument("--root", default=os.environ.get("PROJECT_ROOT") or ".")
    args = parser.parse_args()
    if args.deploy_matrix and args.select is None:
        parser.error("--deploy-matrix requires --select")
    try:
        run(args)
    except InputError as exc:
        fail(str(exc))
    except OSError as exc:
        fail(str(exc))


if __name__ == "__main__":
    main()
