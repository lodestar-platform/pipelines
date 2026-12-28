#!/usr/bin/env python3
"""What the image workflow decides and checks itself (reusable-build-sign-attest.yml).

Usage: image_release.py COMMAND; values come from the environment, answers go to GITHUB_OUTPUT.
  trigger      may this run release, and which identity signs? EVENT_NAME, REF, DEFAULT_BRANCH,
               WORKFLOW_REF (job.workflow_ref), VISIBILITY, ATTESTATIONS_ENABLED, REPOSITORY,
               WORKFLOW_FILE (empty: the image workflow; or the chart release), CHARTS_FOLDER (the
               chart release's; set: a tag NAME-vX.Y.Z of one chart, never vX.Y.Z)
  plan         the matrices, each entry with its slot, and the gates' modes. PLAN (gate_planner.py),
               IMAGES and PLATFORMS (container_matrix.py), PREFIX
  slot         one value of a matrix job's outputs, as AS. OUTPUTS (toJSON), NAME, SLOT (empty:
               the output is NAME itself), KIND (digest|artifact), AS, OPTIONAL (true: may be empty)
  slots        the values of all platforms of one image, comma-joined, as AS. OUTPUTS, NAME,
               PLATFORMS, ID, KIND, AS, OPTIONAL (true: empty when one is missing)
  run-tag      the tag of this run: <TAG>-run<RUN_ID>.<RUN_ATTEMPT>
  highest      latest=true when REF is the highest final tag in TAGS_FILE (one name in a line)
  build-args   the build arguments of one matrix entry. ENTRY, SOURCE_URL, OWNER, REF_NAME, SHA,
               CREATED
  metadata-digest  print the digest that `imagetools create --metadata-file` wrote (METADATA_FILE)
  evidence     the documents to sign of one image, from its reports below IN_DIR. ID, COMMIT,
               PROFILE, MODES, FAIL_LEVEL, OUT_DIR
  sign-inputs  check the index and every digest and document before anything is signed. ID,
               IMAGE_SLOT, REPOSITORY, PREFIX, COMMIT, PROFILE, MODES, PLATFORMS, CANDIDATE,
               BUILD_OUTPUTS, INDEX_OUTPUTS, INDEX_RAW (the index as the registry has it), IN_DIR,
               OUT_DIR
  images       {"<id>": "<repository>@<digest>"} of all images. IMAGES, INDEX_OUTPUTS

Exit codes: 0 done, 1 refused (one line says why), 2 misuse.
"""

from __future__ import annotations

import json
import os
import re
import sys
import uuid
from pathlib import Path

WORKFLOWS = "lodestar-platform/pipelines/.github/workflows/"
RELEASES = ("reusable-build-sign-attest.yml", "reusable-chart-release.yml")
NUMBER = r"(0|[1-9][0-9]*)"
FINAL_TAG = rf"refs/tags/v{NUMBER}\.{NUMBER}\.{NUMBER}"
# The tag of one of several charts, and NAME as it names its folder and its package.
CHART_TAG = (
    r"refs/tags/(?P<name>[a-z][a-z0-9]*(-[a-z0-9]+)*)"
    rf"-v(?P<version>{NUMBER}\.{NUMBER}\.{NUMBER}(-rc\.{NUMBER})?)"
)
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
# The workflow declares exactly this many outputs of a matrix job: one for each slot.
IMAGE_SLOTS = 6
PLATFORM_SLOTS = 12
KIND_OF_VALUE = {"digest": DIGEST, "artifact": r"[1-9][0-9]*"}
INDEX_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
)
MANIFEST_TYPES = (
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)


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


def pick(outputs: dict, name: str, slot: object, kind: str, optional: bool = False) -> str:
    """One value of a job's outputs: `<name>-<slot>`, or `name` where there is no slot."""
    key = name if slot is None else f"{name}-{slot}"
    value = outputs.get(key, "")
    if value == "" and optional:
        return ""
    need(value != "", f"the output {key} is missing or empty")
    return fits(KIND_OF_VALUE[kind], value, f"the output {key}")


def slot_of(value: object, limit: int) -> int:
    need(type(value) is int and 0 <= value < limit, "a slot out of range")
    return value


def platforms_of(text: str, image: str) -> list[dict]:
    wanted = [p for p in read_json(text, "PLATFORMS").get("include") or [] if p.get("id") == image]
    need(wanted, "an image without a platform")
    for entry in wanted:
        need(entry.get("platform") in PLATFORMS, "an unknown platform")
        slot_of(entry.get("slot"), PLATFORM_SLOTS)
    return wanted


def optional() -> bool:
    return os.environ.get("OPTIONAL") == "true"


def one_slot() -> None:
    text = os.environ.get("SLOT", "")
    slot = slot_of(int(fits(NUMBER, text, "SLOT")), PLATFORM_SLOTS) if text else None
    outputs = read_json(env("OUTPUTS"), "OUTPUTS")
    found = pick(outputs, env("NAME"), slot, env("KIND"), optional())
    emit(**{env("AS"): found})


def all_slots() -> None:
    outputs, name, kind = read_json(env("OUTPUTS"), "OUTPUTS"), env("NAME"), env("KIND")
    found = [
        pick(outputs, name, entry["slot"], kind, optional())
        for entry in platforms_of(env("PLATFORMS"), fits(ID, env("ID"), "the image id"))
    ]
    # A statement of some platforms alone would pass for the whole image.
    emit(**{env("AS"): ",".join(found) if all(found) else ""})


def run_tag() -> None:
    run = fits(NUMBER, env("RUN_ID"), "RUN_ID")
    attempt = fits(NUMBER, env("RUN_ATTEMPT"), "RUN_ATTEMPT")
    suffix = f"-run{run}.{attempt}"
    emit(tag=fits(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", env("TAG"), "TAG")[: 128 - len(suffix)] + suffix)


def highest() -> None:
    """`latest` follows the highest final version of the repository's tags, as numbers."""
    ref = re.fullmatch(FINAL_TAG, env("REF"))
    need(ref, "not a final tag")
    try:
        names = Path(env("TAGS_FILE")).read_text(encoding="utf-8").split()
    except (OSError, ValueError) as error:
        raise Refused("cannot read the tags") from error
    found = (re.fullmatch(FINAL_TAG, f"refs/tags/{name}") for name in names)
    versions = {tuple(map(int, match.groups())) for match in found if match}
    own = tuple(map(int, ref.groups()))
    need(own in versions, "the list of tags lacks this run's tag")
    emit(latest="true" if own == max(versions) else "false")


def check_index(path: Path, wanted: list[tuple[str, str]]) -> None:
    """The index holds exactly the platforms that this run built, and nothing else."""
    index = read_file(path)
    need(index.get("mediaType") in INDEX_TYPES, "not an image index")
    manifests = index.get("manifests")
    need(isinstance(manifests, list) and manifests, "an index without manifests")
    found = []
    for child in manifests:
        need(isinstance(child, dict), "an entry of the index is no object")
        need(child.get("mediaType") in MANIFEST_TYPES, "the index holds something else than images")
        platform = child.get("platform")
        need(isinstance(platform, dict), "an entry of the index without a platform")
        allowed = {"os", "architecture"}
        if platform.get("architecture") == "arm64" and platform.get("variant") == "v8":
            allowed.add("variant")
        need(set(platform) <= allowed, "a platform with fields of its own")
        need("vnd.docker.reference.type" not in (child.get("annotations") or {}), "an attestation")
        name = f"{platform.get('os')}/{platform.get('architecture')}"
        found.append((name, fits(DIGEST, child.get("digest"), "a digest of the index")))
    need(
        sorted(found) == sorted(wanted),
        "the index does not hold exactly the platforms that were built",
    )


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
    file = os.environ.get("WORKFLOW_FILE") or RELEASES[0]
    need(file in RELEASES, "an unknown release workflow")
    if file == RELEASES[1] and os.environ.get("CHARTS_FOLDER"):
        need(
            ref == branch or re.fullmatch(CHART_TAG, ref),
            "nothing to release: with charts-folder, push a tag NAME-vX.Y.Z or NAME-vX.Y.Z-rc.N "
            "(or push to the default branch, which publishes no chart)",
        )
    else:
        need(
            ref == branch or ref.startswith("refs/tags/v"),
            "nothing to release: push to the default branch or push a v* tag",
        )
    called = env("WORKFLOW_REF")
    path, _, version = called.partition("@")
    need(path == WORKFLOWS + file, f"this workflow must be {WORKFLOWS}{file}")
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
    need(len(images) <= IMAGE_SLOTS, f"at most {IMAGE_SLOTS} images")
    need(len(platforms) <= PLATFORM_SLOTS, f"at most {PLATFORM_SLOTS} images and platforms")
    images = [image | {"slot": slot} for slot, image in enumerate(images)]
    platforms = [entry | {"slot": slot} for slot, entry in enumerate(platforms)]
    level = (planned.get("settings") or {}).get("vulnerability", {}).get("fail_level")
    emit(
        images=compact({"include": images}),
        platforms=compact({"include": platforms}),
        profile=fits(r"lite|standard|production", planned.get("profile"), "the profile"),
        fail_level=fits(r"negligible|low|medium|high|critical", level, "the fail level"),
        backend=repositories.get(BACKEND, ""),
        backend_slot=next((str(i["slot"]) for i in images if i["id"] == BACKEND), ""),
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
    # A document of its own needs a serial of its own, and actions/attest refuses one without.
    merged["serialNumber"] = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, digest)}"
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
    image_slot = slot_of(int(fits(NUMBER, env("IMAGE_SLOT"), "IMAGE_SLOT")), IMAGE_SLOTS)
    indexes = read_json(env("INDEX_OUTPUTS"), "INDEX_OUTPUTS")
    index = pick(indexes, "digest", image_slot, "digest")
    builds = read_json(env("BUILD_OUTPUTS"), "BUILD_OUTPUTS")
    outputs = {"digest": index}
    wanted = platforms_of(env("PLATFORMS"), image)
    built = [(p["platform"], pick(builds, "digest", p["slot"], "digest")) for p in wanted]
    check_index(Path(env("INDEX_RAW")), built)
    documents = []
    for platform, digest in built:
        arch = platform.split("/")[1]
        slug = f"linux-{arch}"
        outputs[f"{arch}_digest"] = digest
        path = source / "sbom" / f"{image}.{slug}.image.sbom.cdx.json"
        document = read_file(path)
        need(document.get("bomFormat") == "CycloneDX", f"{path.name}: not a CycloneDX SBOM")
        for field in ("specVersion", "serialNumber"):  # actions/attest refuses one without
            need(document.get(field), f"{path.name}: a CycloneDX SBOM without {field}")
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
    indexes = read_json(env("INDEX_OUTPUTS"), "INDEX_OUTPUTS")
    found = {}
    for entry in read_json(env("IMAGES"), "IMAGES")["include"]:
        image = fits(ID, entry.get("id"), "an image id")
        digest = pick(indexes, "digest", slot_of(entry.get("slot"), IMAGE_SLOTS), "digest")
        found[image] = f"{entry['repository']}@{digest}"
    emit(images=compact(found))


def metadata_digest() -> None:
    # `imagetools create` writes a descriptor; `build` writes "containerimage.digest" instead.
    descriptor = read_file(Path(env("METADATA_FILE"))).get("containerimage.descriptor")
    found = descriptor.get("digest") if isinstance(descriptor, dict) else None
    print(fits(DIGEST, found, "digest"))


COMMANDS = {
    "trigger": trigger,
    "plan": plan,
    "slot": one_slot,
    "slots": all_slots,
    "run-tag": run_tag,
    "highest": highest,
    "metadata-digest": metadata_digest,
    "build-args": build_args,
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
