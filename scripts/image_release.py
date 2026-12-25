#!/usr/bin/env python3
"""What the image workflow decides and checks itself (reusable-build-sign-attest.yml).

Usage: image_release.py COMMAND; values come from the environment, answers go to GITHUB_OUTPUT.
  trigger      may this run release, and which identity signs? EVENT_NAME, REF, DEFAULT_BRANCH,
               WORKFLOW_REF (job.workflow_ref), VISIBILITY, ATTESTATIONS_ENABLED, REPOSITORY
  plan         the matrices and the gates' modes. PLAN (gate_planner.py), IMAGES and PLATFORMS
               (container_matrix.py), PREFIX
  build-args   the build arguments of one matrix entry. ENTRY, SOURCE_URL, OWNER, REF_NAME, SHA,
               CREATED
  digest       print the one digest of the file DIGEST_FILE
  evidence     the documents to sign of one image, from its reports below IN_DIR. ID, COMMIT,
               PROFILE, MODES, FAIL_LEVEL, OUT_DIR
  sign-inputs  check every digest and document before anything is signed. ID, REPOSITORY, PREFIX,
               COMMIT, PROFILE, MODES, PLATFORMS, CANDIDATE, IN_DIR, OUT_DIR
  images       {"<id>": "<repository>@<digest>"} of all images. IMAGES, IN_DIR

Exit codes: 0 done, 1 refused (one line says why), 2 misuse.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

WORKFLOW = "lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml"
NUMBER = r"(0|[1-9][0-9]*)"
FINAL_TAG = rf"refs/tags/v{NUMBER}\.{NUMBER}\.{NUMBER}"
COMMIT = r"[0-9a-f]{40}"
DIGEST = r"sha256:[0-9a-f]{64}"
ID = r"[a-z0-9][a-z0-9-]*"
NAME = r"[a-z0-9]+([._-]+[a-z0-9]+)*"
PLATFORMS = ("linux/amd64", "linux/arm64")
MODES = ("required", "advisory", "off")
# The gates this workflow owns, and the document that each one's evidence is.
GATES = ("signed-images", "sbom", "vulnerability", "licences", "dast", "container-hardening")
KINDS = {"vulnerability-scan": "vulnerability", "licences": "licences", "dast": "dast"}
BACKEND = "backend"


class Refused(Exception):
    """Nothing goes on from here."""


def need(ok: object, message: str) -> None:
    if not ok:
        raise Refused(message)


def env(name: str) -> str:
    value = os.environ.get(name)
    need(value, f"{name} is not set")
    return value


def fits(pattern: str, value: object, what: str) -> str:
    need(isinstance(value, str) and re.fullmatch(pattern, value), f"{what} has a wrong form")
    return value


def read_json(text: str, what: str) -> dict:
    try:
        found = json.loads(text)
    except (ValueError, RecursionError) as error:
        raise Refused(f"{what} is not JSON") from error
    need(isinstance(found, dict), f"{what} is not an object")
    return found


def read_file(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        raise Refused(f"cannot read {path.name}") from error
    return read_json(text, path.name)


def emit(**values: str) -> None:
    with Path(env("GITHUB_OUTPUT")).open("a", encoding="utf-8") as out:
        for name, value in values.items():
            need("\n" not in value and "\r" not in value, f"{name} holds a line break")
            out.write(f"{name.replace('_', '-')}={value}\n")


def compact(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


def digest_of(path: Path) -> str:
    """A file that holds one digest and nothing else."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        raise Refused(f"no digest file {path.name}") from error
    return fits(DIGEST, text.removesuffix("\n"), f"the digest in {path.name}")


def image_prefix(repository: str) -> str:
    """ghcr.io/OWNER/REPO/ in lower case: every image of the project lies below it."""
    owner, _, name = repository.lower().partition("/")
    fits(NAME, owner, "the owner")
    fits(NAME, name, "the repository's name")
    return f"ghcr.io/{owner}/{name}/"


def check_repository(repository: object, prefix: str) -> str:
    need(
        isinstance(repository, str) and repository.startswith(prefix), "an image outside " + prefix
    )
    fits(rf"{NAME}(/{NAME})*", repository.removeprefix(prefix), "an image name")
    return repository


def trigger() -> None:
    event, ref = env("EVENT_NAME"), env("REF")
    need(event == "push", f"nothing to release on {event!r}: this workflow runs on a push")
    branch = f"refs/heads/{env('DEFAULT_BRANCH')}"
    need(
        ref == branch or ref.startswith("refs/tags/v"),
        "nothing to release: push to the default branch or push a v* tag",
    )
    called = env("WORKFLOW_REF")
    path, _, version = called.partition("@")
    need(path == WORKFLOW, f"this workflow must be {WORKFLOW}")
    final = re.fullmatch(FINAL_TAG, version) is not None
    need(
        final or re.fullmatch(COMMIT, version),
        "call this workflow at a final release tag vX.Y.Z (a full commit id for a trial only)",
    )
    need(
        os.environ.get("VISIBILITY") == "public"
        or os.environ.get("ATTESTATIONS_ENABLED") == "true",
        "a private repository needs attestations (GitHub Enterprise Cloud): "
        "set the variable ATTESTATIONS_ENABLED to true",
    )
    publish = final and re.fullmatch(FINAL_TAG, ref) is not None
    emit(
        identity=f"https://github.com/{called}",
        candidate="false" if final else "true",
        publish="true" if publish else "false",
        prefix=image_prefix(env("REPOSITORY")),
    )


def plan() -> None:
    planned = read_json(env("PLAN"), "PLAN")
    gates = planned.get("gates")
    need(isinstance(gates, dict), "the plan has no gates")
    modes = {}
    for gate in GATES:
        cell = gates.get(gate)
        need(isinstance(cell, dict) and cell.get("mode") in MODES, f"no mode for the gate {gate}")
        modes[gate] = cell["mode"]
    need(modes["signed-images"] == "required", "the gate signed-images is off: nothing to sign")
    prefix = env("PREFIX")
    images, platforms = [], []
    for entry in read_json(env("IMAGES"), "IMAGES").get("include") or []:
        images.append(
            {
                "id": fits(ID, entry.get("id"), "an image id"),
                "repository": check_repository(entry.get("repository"), prefix),
            }
        )
    need(images, "no image")
    repositories = {image["id"]: image["repository"] for image in images}
    need(len(set(repositories.values())) == len(images), "two images of one name")
    for entry in read_json(env("PLATFORMS"), "PLATFORMS").get("include") or []:
        need(entry.get("id") in repositories, "a platform of no image")
        need(entry.get("repository") == repositories[entry["id"]], "a platform of another name")
        need(entry.get("platform") in PLATFORMS, "an unknown platform")
        need(entry.get("slug") == entry["platform"].replace("/", "-"), "a wrong slug")
        platforms.append(entry)
    need({p["id"] for p in platforms} == set(repositories), "an image without a platform")
    level = (planned.get("settings") or {}).get("vulnerability", {}).get("fail_level")
    emit(
        images=compact({"include": images}),
        platforms=compact({"include": platforms}),
        profile=fits(r"lite|standard|production", planned.get("profile"), "the profile"),
        fail_level=fits(r"negligible|low|medium|high|critical", level, "the fail level"),
        backend=repositories.get(BACKEND, ""),
        modes=compact(modes),
        **{gate.replace("-", "_"): mode for gate, mode in modes.items()},
    )


def build_args() -> None:
    entry = read_json(env("ENTRY"), "ENTRY")
    source = env("SOURCE_URL")
    lines = [f"{key}={value}" for key, value in (entry.get("build_args") or {}).items()]
    lines += [
        f"SOURCE_URL={source}",
        f"IMAGE_URL={source}",
        f"IMAGE_VENDOR={env('OWNER')}",
        f"VCS_REF={env('SHA')}",
        f"VCS_BRANCH={env('REF_NAME')}",
        f"BUILD_DATE={env('CREATED')}",
    ]
    need(not any("\n" in line or "\r" in line for line in lines), "a build argument of two lines")
    with Path(env("GITHUB_OUTPUT")).open("a", encoding="utf-8") as out:
        out.write("build-args<<BUILD_ARGS_END\n" + "\n".join(lines) + "\nBUILD_ARGS_END\n")


def tool_version(tool: str) -> str:
    """The pinned version of a scanner, from this repository's configuration."""
    config = (Path(__file__).resolve().parents[1] / "infra/security/config.yaml").read_text()
    if tool == "zap":
        found = re.search(r"^  zap_image: [^:\s]+:([\w.-]+)@sha256:", config, re.M)
    else:
        found = re.search(rf"^  {tool}: (v[\d.]+)\s*$", config, re.M)
    need(found, f"no pinned version of {tool}")
    return found[1]


def evidence_documents() -> int:
    import evidence

    modes = read_json(env("MODES"), "MODES")
    source, out = Path(env("IN_DIR")), Path(env("OUT_DIR"))
    out.mkdir(parents=True, exist_ok=True)
    status = 0
    for kind, gate in KINDS.items():
        mode = modes.get(gate)
        need(mode in MODES, f"no mode for the gate {gate}")
        if mode == "off" or (kind == "dast" and env("ID") != BACKEND):
            continue
        if kind == "dast":
            reports = [str(source / "dast" / name) for name in ("report.json", "zap.json")]
            extra, tool = [], "zap"
        else:
            reports = [str(p) for p in sorted((source / kind).glob("*.json"))]
            reports = reports or [str(source / kind / "no-report.json")]
            tool = "grype" if kind == "vulnerability-scan" else "grant"
            extra = ["--fail-on", env("FAIL_LEVEL")] if kind == "vulnerability-scan" else []
        code = evidence.main(
            [
                kind,
                "--commit",
                env("COMMIT"),
                "--profile",
                env("PROFILE"),
                "--mode",
                mode,
                "--tool-version",
                tool_version(tool),
                "--out",
                str(out / f"{kind}.json"),
                *extra,
                *reports,
            ]
        )
        if code and mode == "required":
            status = 1
        elif code:
            print(f"::warning::no {kind} statement: its advisory check left no report to judge")
    return status


def merged_sbom(documents: list[dict], digest: str) -> dict:
    """One CycloneDX document of the index: the components of all platforms, each once."""
    first = documents[0]
    if len(documents) == 1:
        return first
    components = {}
    for document in documents:
        for component in document.get("components") or []:
            key = tuple(str(component.get(k)) for k in ("type", "name", "version", "purl"))
            components.setdefault(key, component)
    merged = {k: v for k, v in first.items() if k not in ("dependencies", "serialNumber")}
    merged["components"] = list(components.values())
    subject = (merged.get("metadata") or {}).get("component")
    if isinstance(subject, dict):
        subject["version"] = digest
    return merged


def check_document(path: Path, kind: str, mode: str) -> None:
    document = read_file(path)
    need(document.get("commit") == env("COMMIT"), f"{kind}: a statement of another commit")
    need(document.get("profile") == env("PROFILE"), f"{kind}: a statement of another profile")
    need(document.get("mode") == mode, f"{kind}: a statement of another mode")
    need(document.get("result") in ("passed", "failed"), f"{kind}: no result")
    need(mode != "required" or document["result"] == "passed", f"{kind}: required, and it failed")
    need(
        not document.get("candidate") or env("CANDIDATE") == "true",
        f"{kind}: a statement made with a candidate of the CI",
    )


def sign_inputs() -> None:
    modes = read_json(env("MODES"), "MODES")
    image = fits(ID, env("ID"), "the image id")
    check_repository(env("REPOSITORY"), env("PREFIX"))
    source, out = Path(env("IN_DIR")), Path(env("OUT_DIR"))
    out.mkdir(parents=True, exist_ok=True)
    index = digest_of(source / "index" / image)
    outputs = {"digest": index}
    wanted = [
        p for p in read_json(env("PLATFORMS"), "PLATFORMS")["include"] if p.get("id") == image
    ]
    need(wanted, "an image without a platform")
    documents = []
    for platform in wanted:
        need(platform.get("platform") in PLATFORMS, "an unknown platform")
        arch = platform["platform"].split("/")[1]
        slug = f"linux-{arch}"
        outputs[f"{arch}_digest"] = digest_of(source / "platform" / f"{image}.{slug}")
        path = source / "sbom" / f"{image}.{slug}.image.sbom.cdx.json"
        document = read_file(path)
        need(document.get("bomFormat") == "CycloneDX", f"{path.name}: not a CycloneDX SBOM")
        documents.append(document)
        outputs[f"{arch}_sbom"] = str(path)
    merged = out / "index.sbom.cdx.json"
    merged.write_text(json.dumps(merged_sbom(documents, index)), encoding="utf-8")
    outputs["sbom"] = str(merged)
    for kind, gate in [*KINDS.items(), ("test-summary", None)]:
        folder = "tests" if gate is None else "evidence"
        path = source / folder / f"{kind}.json"
        mode = "required" if gate is None else modes.get(gate)
        need(mode in MODES, f"no mode for the gate {gate}")
        if mode == "off" or (kind == "dast" and image != BACKEND):
            need(not path.exists(), f"{kind}: a statement of a check that did not run")
        elif path.exists():
            check_document(path, kind, mode)
            outputs[kind.replace("-", "_")] = str(path)
        else:
            need(mode != "required", f"{kind}: the required statement is missing")
    emit(**outputs)


def images() -> None:
    source = Path(env("IN_DIR"))
    found = {}
    for entry in read_json(env("IMAGES"), "IMAGES")["include"]:
        image = fits(ID, entry.get("id"), "an image id")
        found[image] = f"{entry['repository']}@{digest_of(source / image)}"
    emit(images=compact(found))


COMMANDS = {
    "trigger": trigger,
    "plan": plan,
    "build-args": build_args,
    "digest": lambda: print(digest_of(Path(env("DIGEST_FILE")))),
    "evidence": evidence_documents,
    "sign-inputs": sign_inputs,
    "images": images,
}


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in COMMANDS:
        print(f"usage: image_release.py {'|'.join(COMMANDS)}", file=sys.stderr)
        return 2
    try:
        return COMMANDS[argv[0]]() or 0
    except Refused as error:
        print(f"::error::{str(error)[:300]}".replace("\n", " "))
        return 1
    except Exception as error:  # anything that cannot be read is refused
        print(f"::error::image_release: {type(error).__name__}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
