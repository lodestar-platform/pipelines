#!/usr/bin/env python3
"""What the chart release decides and checks itself (reusable-chart-release.yml).

Usage: chart_release.py COMMAND; values come from the environment, answers go to GITHUB_OUTPUT.
It runs in the project's folder. The trigger rules are those of image_release.py trigger.
  plan         is there a chart to publish, under which version and name?
               REF, CANDIDATE, RUN_ID, RUN_ATTEMPT, PREFIX, CHART_DIRECTORY, CHARTS_FOLDER
               (empty: the one chart on vX.Y.Z; else the chart NAME of it on NAME-vX.Y.Z)
  sign-inputs  check the pushed manifest and the test summary before anything is signed.
               MANIFEST (as the registry has it), DIGEST, PACKAGE_SHA256, TESTS_DIR, COMMIT,
               PROFILE, CANDIDATE

Exit codes: 0 done, 1 refused (one line says why), 2 misuse.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from image_release import (
    CHART_TAG,
    DIGEST,
    NUMBER,
    Refused,
    check_document,
    emit,
    env,
    fits,
    need,
    read_file,
)

PRE_PART = r"(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
# A version tag as semver has it. Build metadata (`+`) is no part of an OCI tag.
VERSION_TAG = rf"refs/tags/v{NUMBER}\.{NUMBER}\.{NUMBER}(-{PRE_PART}(\.{PRE_PART})*)?"
CHART_NAME = r"[a-z0-9]+(-[a-z0-9]+)*"
CONFIG_TYPE = "application/vnd.cncf.helm.config.v1+json"
LAYER_TYPE = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"


def version_of(ref: str, candidate: bool) -> str:
    """The chart's version; empty where nothing is published."""
    if ref.startswith("refs/tags/"):
        need(
            re.fullmatch(VERSION_TAG, ref),
            "no chart for this tag: it must be vX.Y.Z or vX.Y.Z-PRE (semver, without `+`)",
        )
        version = ref.removeprefix("refs/tags/v")
    elif candidate:
        version = "0.0.0"  # a trial never takes a real version
    else:
        return ""
    return full_version(version, candidate)


def full_version(version: str, candidate: bool) -> str:
    if candidate:
        run = fits(NUMBER, env("RUN_ID"), "RUN_ID")
        version += f"-candidate.{run}.{fits(NUMBER, env('RUN_ATTEMPT'), 'RUN_ATTEMPT')}"
    need(len(version) <= 128, "the version is too long for a tag")
    return version


def read_chart(directory: str, what: str) -> dict:
    # Here, so that the signing job needs no PyYAML.
    from gate_planner import PlanError, read_yaml

    root = Path.cwd().resolve()
    path = root / directory / "Chart.yaml"
    need(
        path.resolve() == path and path.is_relative_to(root),
        f"{what} must be a folder of the project, without `..` or a link",
    )
    try:
        chart = read_yaml(path)
    except PlanError as error:
        raise Refused("cannot read the chart's Chart.yaml") from error
    need(isinstance(chart, dict), "Chart.yaml is not a mapping")
    return chart


def chart_name(directory: str) -> str:
    name = read_chart(directory, "chart-directory").get("name")
    return fits(CHART_NAME, name, "the name in Chart.yaml (lower case)")


def profile_name() -> str:
    from gate_planner import PlanError, project_profile

    path = Path("project.yaml")
    try:
        return project_profile(path) if path.exists() else "standard"
    except PlanError as error:
        raise Refused(str(error)) from error


def publish(version: str, name: str, registry: str, **more: str) -> None:
    emit(
        release="true",
        version=version,
        name=name,
        registry=registry,
        chart=f"{registry}/{name}",
        profile=profile_name(),
        **more,
    )


def publish_nothing(tag: str) -> None:
    line = f"No chart is published for a push to the default branch: push a tag {tag}."
    print(line)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as out:
            out.write(line + "\n")
    emit(release="false")


IMAGE_LIST = ".github/container-images.yml"


def refuse_an_image_s_package(package: str) -> None:
    """A chart of several lies beside the images, so none of them may have its name."""
    path = Path(IMAGE_LIST)
    if not path.exists() and not path.is_symlink():
        return
    from gate_planner import PlanError, read_yaml

    owner, repo = package.split("/")[1:3]
    try:
        listed = read_yaml(path)
    except PlanError as error:
        raise Refused(f"cannot read {IMAGE_LIST}") from error
    images = listed.get("images") if isinstance(listed, dict) else None
    need(isinstance(images, list), f"{IMAGE_LIST} has no list of images")
    for image in images:
        repository = image.get("repository") if isinstance(image, dict) else None
        need(isinstance(repository, str), f"{IMAGE_LIST}: an image without a repository")
        repository = repository.replace("${OWNER}", owner).replace("${REPO}", repo)
        need("$" not in repository, f"{IMAGE_LIST}: an unknown placeholder")
        need(
            repository.lower() != package,
            f"{package} is an image of this repository: a chart cannot have its package",
        )


def plan_one_of_several(folder: str, candidate: bool) -> None:
    """The chart that the tag names, when what its Chart.yaml says is what the tag says."""
    need(env("CHART_DIRECTORY") == "charts/app", "set chart-directory or charts-folder, not both")
    parts = [] if folder == "." else folder.split("/")
    need(
        not {"", ".", ".."} & set(parts),
        "charts-folder must be `.` or a folder of the project, without `..`",
    )
    ref = env("REF")
    if ref.startswith("refs/heads/"):  # the trigger lets the default branch alone through
        publish_nothing("NAME-vX.Y.Z")
        return
    tag = re.fullmatch(CHART_TAG, ref)
    need(
        tag, "no chart for this ref: with charts-folder it is a tag NAME-vX.Y.Z or NAME-vX.Y.Z-rc.N"
    )
    name, version = tag["name"], tag["version"]
    directory = "/".join([*parts, name])
    need(
        Path(directory, "Chart.yaml").is_file(),
        f"no chart {name}: {directory}/Chart.yaml is missing",
    )
    chart = read_chart(directory, "charts-folder and the chart in it")
    need(chart.get("name") == name, f"the name in Chart.yaml must be {name}, as the tag says")
    need(
        chart.get("version") == version,
        f"the version in Chart.yaml must be {version}, as the tag says",
    )
    registry = env("PREFIX").removesuffix("/")
    refuse_an_image_s_package(f"{registry}/{name}")
    publish(
        full_version(version, candidate),
        name,
        registry,
        chart_directory=directory,
        release_ref=ref,
    )


def plan() -> None:
    candidate = fits("true|false", env("CANDIDATE"), "CANDIDATE") == "true"
    if folder := os.environ.get("CHARTS_FOLDER"):
        plan_one_of_several(folder, candidate)
        return
    version = version_of(env("REF"), candidate)
    if not version:
        publish_nothing("vX.Y.Z")
        return
    directory = env("CHART_DIRECTORY")
    name = chart_name(directory)
    publish(version, name, env("PREFIX") + "charts", chart_directory=directory)


def sign_inputs() -> None:
    """What is signed is what was packaged."""
    digest = fits(DIGEST, env("DIGEST"), "the digest of the push")
    packaged = "sha256:" + fits(r"[0-9a-f]{64}", env("PACKAGE_SHA256"), "the package's sha256")
    manifest = read_file(Path(env("MANIFEST")))
    config = manifest.get("config")
    need(
        isinstance(config, dict) and config.get("mediaType") == CONFIG_TYPE,
        "the manifest is no helm chart",
    )
    layers = manifest.get("layers")
    need(
        isinstance(layers, list)
        and len(layers) == 1
        and isinstance(layers[0], dict)
        and layers[0].get("mediaType") == LAYER_TYPE,
        "the manifest does not hold exactly one chart",
    )
    need(layers[0].get("digest") == packaged, "the pushed chart is not the packaged one")
    summary = Path(env("TESTS_DIR")) / "test-summary.json"
    check_document(summary, "test-summary", "required")
    emit(digest=digest, test_summary=str(summary))


COMMANDS = {"plan": plan, "sign-inputs": sign_inputs}


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in COMMANDS:
        print(f"usage: chart_release.py {'|'.join(COMMANDS)}", file=sys.stderr)
        return 2
    try:
        COMMANDS[argv[0]]()
    except Refused as error:
        print(f"::error::{str(error)[:300]}".replace("\n", " "))
        return 1
    except Exception as error:  # anything that cannot be read is refused
        print(f"::error::chart_release: {type(error).__name__}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
