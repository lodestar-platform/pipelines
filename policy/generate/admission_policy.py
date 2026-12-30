#!/usr/bin/env python3
"""Write the Kyverno policies that admit one project's images.

Usage: admission_policy.py --profile P --repository OWNER/REPO [--accept-own-signer] [--out DIR]
       [--environment ENV --namespace NS [--namespace NS ...] [--only-namespaces]
       [--allow-below ADDRESS/ ...] [--allow-image REFERENCE@sha256:HEX ...]]
       [--mode audit|enforce] [--unreachable refuse|allow] [--webhook-timeout SECONDS]
       [--namespace-label KEY=VALUE]

Without --out the policies go to stdout; with it, to verify-images.yaml and deny-image-aliases.yaml
in DIR. When the environment's level (policy/environments.yaml) is stricter than the profile, there
is a third one, verify-images-ENV.yaml, for the namespaces alone. With --only-namespaces the two
Kyverno files are verify-images-ENV.yaml and deny-image-aliases-ENV.yaml. --allow-below or
--allow-image add allow-images-ENV.yaml, Kubernetes' own rule. docs/admission.md says what is
admitted. No network.

Exit codes: 0 written, 2 refused: one line on stderr and nothing written.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import gate_planner  # noqa: E402
import image_release  # noqa: E402

PREDICATES = ROOT / "policy" / "predicates"
ENVIRONMENTS = ROOT / "policy" / "environments.yaml"
ENVIRONMENT_NAMES = ("preview", "dev", "qa", "prod")
NAMESPACE = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
ISSUER = "https://token.actions.githubusercontent.com"
WORKFLOW = "lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml"
OWN_WORKFLOW = ".github/workflows/reusable-build.yml"
NUMBER = "(0|[1-9][0-9]*)"
PROVENANCE = "https://slsa.dev/provenance/v1"
SBOM = "https://cyclonedx.org/bom"
# The one image whose dast statement is asked for: only the backend is scanned.
DAST_IMAGE = "backend"
API = "policies.kyverno.io/v1"
NATIVE_API = "admissionregistration.k8s.io/v1"
MODES = ("enforce", "audit")
UNREACHABLE = {"refuse": "Fail", "allow": "Ignore"}
# Seconds: an Ignore webhook is waited for too.
AUDIT_TIMEOUT = 5
LABEL_NAME = "[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?"
LABEL = rf"([a-z0-9.-]{{1,253}}/)?{LABEL_NAME}=({LABEL_NAME})?"
# A registry's name has a dot or a port, or is localhost: anything else is Docker Hub's.
HOST = r"(localhost(:[0-9]+)?|[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]+)?|[a-z0-9-]+:[0-9]+)"
ADDRESS = rf"{HOST}/([a-z0-9]+([._-]+[a-z0-9]+)*/)*"
BY_DIGEST = "[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}"


def final_tag_identity() -> str:
    path = WORKFLOW.replace(".", r"\.")
    return rf"^https://github\.com/{path}@refs/tags/v{NUMBER}\.{NUMBER}\.{NUMBER}$"


def own_identity(repository: str) -> str:
    path = f"{repository}/{OWN_WORKFLOW}".replace(".", r"\.")
    return rf"^https://github\.com/{path}@refs/(heads/main|tags/v[^/]+)$"


def statements(profile: str) -> list[tuple[str, str]]:
    """(kind, predicate type) of each of our statements that an image of this profile needs.

    The test summary always; another kind when its gate (image_release.KINDS) is required on main.
    """
    gates = gate_planner.load_gates()
    rows = gate_planner.load_profile(profile, gates)["gates"]
    found = []
    for path in sorted(PREDICATES.glob("*.schema.json")):
        kind = path.name.removesuffix(".schema.json")
        gate = image_release.KINDS.get(kind)
        gate_planner.need(
            kind == "test-summary" or gate in gates, f"no gate for the statement {kind}"
        )
        if gate is None or rows[gate]["main"]["mode"] == "required":
            found.append((kind, json.loads(path.read_text(encoding="utf-8"))["$id"]))
    return found


def load_environments() -> dict[str, str]:
    """The lowest level of each environment."""
    data = gate_planner.read_yaml(ENVIRONMENTS)
    found = data.get("environments") if gate_planner.has_keys(data, ["environments"]) else None
    gate_planner.need(
        gate_planner.has_keys(found, ENVIRONMENT_NAMES)
        and all(level in gate_planner.PROFILES for level in found.values()),
        f"{ENVIRONMENTS}: needs `environments` with a level for each of "
        f"{', '.join(ENVIRONMENT_NAMES)}",
    )
    return found


def level(profile: str, environment: str, floors: dict[str, str]) -> str:
    """The stricter of the profile and the environment's lowest level."""
    return max(profile, floors[environment], key=gate_planner.PROFILES.index)


def hint(environment: str, profile: str) -> str:
    return f"{environment} asks for the profile {profile}: set it in project.yaml and release again"


def attestor(name: str, identity: str, repository: str) -> dict:
    return {
        "name": name,
        "cosign": {
            "keyless": {
                "identities": [{"issuer": ISSUER, "subjectRegExp": identity}],
                "additionalExtensions": {"githubWorkflowRepository": repository},
            },
            "ctlog": {"url": "https://rekor.sigstore.dev"},
        },
    }


def camel(kind: str) -> str:
    first, *rest = kind.split("-")
    return first + "".join(word.capitalize() for word in rest)


def pod_rules() -> list[dict]:
    return [
        {
            "apiGroups": [""],
            "apiVersions": ["v1"],
            "operations": ["CREATE", "UPDATE"],
            "resources": ["pods", "pods/ephemeralcontainers"],
        }
    ]


def policy(kind: str, name: str, spec: dict) -> dict:
    constraints = {"resourceRules": pod_rules()}
    base = {"validationActions": ["Deny"], "failurePolicy": "Fail"}
    return {
        "apiVersion": API,
        "kind": kind,
        "metadata": {"name": name},
        "spec": {**base, "matchConstraints": constraints, **spec},
    }


def verify_policy(
    profile: str, repository: str, own: bool, name: str, environment: str | None = None
) -> dict:
    prefix = f"ghcr.io/{repository.lower()}/"
    needed = statements(profile)
    attestors = [attestor("platform", final_tag_identity(), repository)]
    attestations = [("provenance", PROVENANCE), ("sbom", SBOM)]
    attestations += [(camel(kind), url) for kind, url in needed]
    variables = [
        (
            "allImages",
            "images.?containers.orValue([]) + images.?initContainers.orValue([])"
            " + images.?ephemeralContainers.orValue([])",
        )
    ]
    judged = "variables.allImages"
    if own:
        attestors.append(attestor("own", own_identity(repository), repository))
        variables.append(
            (
                "platformImages",
                "variables.allImages.filter(i,"
                " !(verifyImageSignatures(i, [attestors.own]) > 0"
                " && verifyAttestationSignatures(i, attestations.provenance,"
                " [attestors.own]) > 0))",
            )
        )
        judged = "variables.platformImages"
    backend = f"{prefix}{DAST_IMAGE}"
    if any(kind == "dast" for kind, _ in needed):
        variables.append(
            (
                "backendImages",
                f"{judged}.filter(i, i == '{backend}'"
                f" || i.startsWith('{backend}:') || i.startsWith('{backend}@'))",
            )
        )

    def attested(one: str) -> str:
        return f"verifyAttestationSignatures(i, attestations.{one}, [attestors.platform]) > 0"

    checks = [
        (
            f"{judged}.all(i, verifyImageSignatures(i, [attestors.platform]) > 0)",
            "no signature of the shared build workflow at a final tag",
        ),
        (f"{judged}.all(i, {attested('provenance')})", "no provenance statement"),
        (f"{judged}.all(i, {attested('sbom')})", "no SBOM statement"),
    ]
    # For an environment, the test summary is judged first: an image of a weaker profile has one,
    # so its refusal says what to do, not which other statement is missing.
    ordered = sorted(needed, key=lambda one: environment is not None and one[0] != "test-summary")
    for kind, _ in ordered:
        of = "variables.backendImages" if kind == "dast" else judged
        one = camel(kind)
        checks.append((f"{of}.all(i, {attested(one)})", f"no {kind} statement"))
        other = f"the {kind} statement is not of the profile {profile}"
        if environment is not None:
            other = hint(environment, profile)
        for field, test, message in (
            ("result", "orValue('') == 'passed'", f"the {kind} statement does not say passed"),
            ("profile", f"orValue('') == '{profile}'", other),
            (
                "candidate",
                "orValue(false) == false",
                f"the {kind} statement was made with a candidate of the CI",
            ),
        ):
            value = f"extractPayload(i, attestations.{one}).?predicate.?{field}.{test}"
            checks.append((f"{of}.all(i, {attested(one)} && {value})", message))
    return policy(
        "ImageValidatingPolicy",
        name,
        {
            "webhookConfiguration": {"timeoutSeconds": 30},
            "matchImageReferences": [{"glob": f"{prefix}*"}],
            "validationConfigurations": {
                "mutateDigest": True,
                "verifyDigest": True,
                "required": True,
            },
            "attestors": attestors,
            "attestations": [{"name": n, "intoto": {"type": url}} for n, url in attestations],
            "variables": [{"name": n, "expression": e} for n, e in variables],
            "validations": [
                {"expression": e, "message": f"{m} (docs/admission.md)"} for e, m in checks
            ],
        },
    )


def alias_policy(name: str, canonical: str, hosts: list[str], path: str) -> dict:
    """What the signature policy cannot judge: it matches a container's image string literally.

    Refused: an image of `path` at one of `hosts`, with any port or case, that is not spelled
    `canonical`; and every image of it that a volume mounts, as no policy verifies those.
    """
    escaped = "|".join(host.replace(".", r"\.") for host in hosts)
    name_of = path.replace(".", r"\.")
    pattern = rf"^({escaped})\.?(:[0-9]+)?/{name_of}/"
    variables = [
        (
            "images",
            "object.spec.containers.map(c, c.image) + "
            "object.spec.?initContainers.orValue([]).map(c, c.image) + "
            "object.spec.?ephemeralContainers.orValue([]).map(c, c.image)",
        ),
        (
            "volumes",
            "object.spec.?volumes.orValue([]).filter(v, v.?image.?reference.orValue('') != '')"
            ".map(v, v.image.reference)",
        ),
        (
            "ours",
            "(variables.images + variables.volumes)"
            f".filter(i, i.lowerAscii().matches(r'{pattern}'))",
        ),
    ]
    checks = [
        (
            "!variables.volumes.exists(i, i in variables.ours)",
            f"an image below {canonical} is mounted as a volume, where it is not verified",
        ),
        (
            f"variables.images.all(i, !(i in variables.ours) || i.startsWith('{canonical}'))",
            f"use the lowercase image name {canonical}...; a port or another case would skip"
            " verification",
        ),
    ]
    return policy(
        "ValidatingPolicy",
        name,
        {
            "variables": [{"name": n, "expression": e} for n, e in variables],
            "validations": [
                {"expression": e, "message": f"{m} (docs/admission.md)"} for e, m in checks
            ],
        },
    )


def pod_images(of: str) -> str:
    """CEL: every image a Pod runs or mounts."""
    return (
        f"{of}.spec.containers.map(c, c.image) + "
        f"{of}.spec.?initContainers.orValue([]).map(c, c.image) + "
        f"{of}.spec.?ephemeralContainers.orValue([]).map(c, c.image) + "
        f"{of}.spec.?volumes.orValue([]).filter(v, v.?image.?reference.orValue('') != '')"
        ".map(v, v.image.reference)"
    )


def allow_rule(
    name: str, below: list[str], images: list[str], actions: list[str], selector: dict
) -> list[dict]:
    """Kubernetes' own rule, which holds without Kyverno: where an image may come from."""
    variables = [
        ("images", pod_images("object")),
        # An image that the Pod already has is not judged again: a label or a finalizer of a Pod
        # from before the rule can still change.
        ("before", f"request.operation == 'UPDATE' ? {pod_images('oldObject')} : []"),
        ("below", json.dumps(below) if below else "[''].filter(a, a != '')"),
        ("listed", json.dumps(images) if images else "[''].filter(a, a != '')"),
        (
            "refused",
            "variables.images.filter(i, !(i in variables.before) && !(i in variables.listed)"
            " && !(variables.below.exists(a, i.startsWith(a))"
            " && i.matches('@sha256:[0-9a-f]{64}$')))",
        ),
    ]
    policy = {
        "apiVersion": NATIVE_API,
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": name},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": pod_rules()},
            "variables": [{"name": n, "expression": e} for n, e in variables],
            "validations": [
                {
                    "expression": "variables.refused.size() == 0",
                    "messageExpression": "'not an allowed address with a digest, and not listed: '"
                    " + variables.refused.join(', ') + ' (docs/admission.md)'",
                }
            ],
        },
    }
    binding = {
        "apiVersion": NATIVE_API,
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": name},
        "spec": {
            "policyName": name,
            "validationActions": actions,
            "matchResources": {"namespaceSelector": selector},
        },
    }
    return [policy, binding]


def namespace_selector(namespaces, label: str | None) -> dict:
    found = {}
    if namespaces:
        # The API server sets this label on every namespace, and nobody can change it.
        found["matchExpressions"] = [
            {"key": "kubernetes.io/metadata.name", "operator": "In", "values": list(namespaces)}
        ]
    if label:
        key, value = label.split("=", 1)
        found["matchLabels"] = {key: value}
    return found


def adjust(document: dict, mode: str, unreachable: str, timeout: int | None) -> None:
    """What --mode, --unreachable and --webhook-timeout change in a Kyverno policy."""
    spec = document["spec"]
    spec["failurePolicy"] = UNREACHABLE[unreachable]
    if timeout is not None:
        spec["webhookConfiguration"] = {"timeoutSeconds": timeout}
    if mode == "audit":
        spec["validationActions"] = ["Audit"]
        if document["kind"] == "ImageValidatingPolicy":
            # Kyverno rewrites a tag under Audit too; and without that, asking for a digest
            # would report every tag.
            spec["validationConfigurations"].update(mutateDigest=False, verifyDigest=False)


def tail(repository: str, length: int = 30) -> str:
    lower = repository.lower()
    slug = re.sub(r"[^a-z0-9]+", "-", lower).strip("-")[:length].rstrip("-")
    return f"{slug}-{hashlib.sha256(lower.encode()).hexdigest()[:8]}"


def names(repository: str) -> tuple[str, str]:
    """Policies are cluster-wide: each project needs its own names, at most 63 characters."""
    return f"verify-images-{tail(repository)}", f"deny-image-aliases-{tail(repository)}"


def environment_name(repository: str, environment: str) -> str:
    """The third policy's name: the environment takes its room from the project's part."""
    return f"verify-images-{environment}-{tail(repository, 29 - len(environment))}"


class Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def render(
    profile: str,
    repository: str,
    own: bool,
    environment: str | None = None,
    namespaces: list[str] | tuple[str, ...] = (),
    *,
    mode: str = "enforce",
    unreachable: str | None = None,
    timeout: str | None = None,
    only: bool = False,
    label: str | None = None,
    below: list[str] | tuple[str, ...] = (),
    images: list[str] | tuple[str, ...] = (),
) -> dict[str, str]:
    """File name to text."""
    gate_planner.need(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/(?!\.\.?$)[A-Za-z0-9._-]+", repository),
        "the repository is OWNER/REPO, as GitHub spells it",
    )
    gate_planner.need(
        profile in gate_planner.PROFILES,
        f"the profile is one of {', '.join(gate_planner.PROFILES)}",
    )
    gate_planner.need(
        (environment is None) == (not namespaces), "--environment and --namespace need each other"
    )
    if environment is not None:
        gate_planner.need(
            environment in ENVIRONMENT_NAMES,
            f"the environment is one of {', '.join(ENVIRONMENT_NAMES)}",
        )
        gate_planner.need(
            all(re.fullmatch(NAMESPACE, one) for one in namespaces),
            "a namespace is a Kubernetes namespace name",
        )
        gate_planner.need(len(set(namespaces)) == len(namespaces), "a namespace is named twice")
        gate_planner.need(
            not (own and environment == "prod"),
            "--accept-own-signer is for dev and qa only, not for prod",
        )
    gate_planner.need(mode in MODES, f"the mode is one of {', '.join(MODES)}")
    gate_planner.need(
        unreachable is None or unreachable in UNREACHABLE,
        f"--unreachable is one of {', '.join(UNREACHABLE)}",
    )
    gate_planner.need(
        not (mode == "audit" and unreachable == "refuse"),
        "audit refuses nothing, so --unreachable is allow: leave --unreachable refuse out",
    )
    gate_planner.need(
        timeout is None or re.fullmatch("[1-9]|[12][0-9]|30", timeout),
        "--webhook-timeout is 1 to 30 seconds",
    )
    gate_planner.need(
        label is None or re.fullmatch(LABEL, label), "--namespace-label is KEY=VALUE, a label"
    )
    gate_planner.need(
        all(re.fullmatch(ADDRESS, one) for one in below),
        "--allow-below is REGISTRY/ or REGISTRY/PATH/, lowercase and ending in /",
    )
    gate_planner.need(
        all(re.fullmatch(BY_DIGEST, one) for one in images),
        "--allow-image is an image reference with @sha256: and the digest",
    )
    gate_planner.need(
        environment is not None or not (only or below or images),
        "--only-namespaces, --allow-below and --allow-image need --environment and --namespace",
    )
    loosening = [
        option
        for option, given in (
            ("--mode audit", mode == "audit"),
            ("--unreachable allow", unreachable == "allow"),
            ("--namespace-label", label),
            ("--webhook-timeout", timeout),
        )
        if given
    ]
    gate_planner.need(
        environment is None or only or not loosening,
        f"{', '.join(loosening)} needs --only-namespaces: without it the policies of every"
        " environment have the same names and hold in every namespace, so this run would change"
        " them for prod too",
    )
    seconds = int(timeout) if timeout else (AUDIT_TIMEOUT if mode == "audit" else None)
    reached = unreachable or ("allow" if mode == "audit" else "refuse")
    verify, alias = names(repository)
    said = "".join(
        f", {option}"
        for option, given in (
            ("mode audit", mode == "audit"),
            (f"unreachable {reached}", unreachable == "allow"),
            (f"webhook timeout {timeout}", timeout),
            (f"namespace label {label}", label),
        )
        if given
    )

    def head(more: str = "") -> str:
        return (
            f"# Generated by policy/generate/admission_policy.py for {repository}, profile "
            f"{profile}{', --accept-own-signer' if own else ''}{said}{more}. Do not edit.\n"
        )

    asked = profile
    if environment is not None:
        asked = level(profile, environment, load_environments())
    where = f", environment {environment} at {asked}, namespaces {', '.join(namespaces)}"
    aliases = alias_policy(
        alias,
        f"ghcr.io/{repository.lower()}/",
        ["ghcr.io", "docker.pkg.github.com"],
        repository.lower(),
    )
    documents, heads = {}, {}

    def add(file: str, more: str, *docs: dict) -> None:
        documents[file], heads[file] = docs, head(more)

    def level_policy(name: str) -> dict:
        hinted = environment if asked != profile else None
        return verify_policy(asked, repository, own, name, hinted)

    fence = namespace_selector(namespaces if only else (), label)
    if only:
        # One policy at the level, named for the environment: one run does not replace another's.
        one = level_policy(environment_name(repository, environment))
        aliases["metadata"]["name"] = (
            f"deny-image-aliases-{environment}-{tail(repository, 29 - len(environment))}"
        )
        add(f"verify-images-{environment}.yaml", where, one)
        add(f"deny-image-aliases-{environment}.yaml", where, aliases)
    else:
        add("verify-images.yaml", "", verify_policy(profile, repository, own, verify))
        add("deny-image-aliases.yaml", "", aliases)
    for docs in documents.values():
        if fence:
            docs[0]["spec"]["matchConstraints"]["namespaceSelector"] = fence
    if not only and asked != profile:
        third = level_policy(environment_name(repository, environment))
        third["spec"]["matchConstraints"]["namespaceSelector"] = namespace_selector(
            namespaces, label
        )
        add(f"verify-images-{environment}.yaml", where, third)
    for docs in documents.values():
        adjust(docs[0], mode, reached, seconds)
    if below or images:
        rule = allow_rule(
            f"allow-images-{environment}-{tail(repository, 29 - len(environment))}",
            list(below),
            list(images),
            ["Warn", "Audit"] if mode == "audit" else ["Deny"],
            namespace_selector(namespaces, label),
        )
        add(
            f"allow-images-{environment}.yaml",
            f", environment {environment}, namespaces {', '.join(namespaces)}",
            *rule,
        )
    return {
        file: heads[file] + yaml.dump_all(docs, Dumper=Dumper, sort_keys=False, width=10**6)
        for file, docs in documents.items()
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="admission_policy.py", allow_abbrev=False)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--accept-own-signer", action="store_true")
    parser.add_argument("--environment", action="append", default=[])
    parser.add_argument("--namespace", action="append", default=[])
    parser.add_argument("--mode", default="enforce")
    parser.add_argument("--unreachable")
    parser.add_argument("--webhook-timeout")
    parser.add_argument("--only-namespaces", action="store_true")
    parser.add_argument("--namespace-label", action="append", default=[])
    parser.add_argument("--allow-below", action="append", default=[])
    parser.add_argument("--allow-image", action="append", default=[])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    try:
        gate_planner.need(len(args.environment) <= 1, "one --environment in a run")
        environment = args.environment[0] if args.environment else None
        gate_planner.need(len(args.namespace_label) <= 1, "one --namespace-label in a run")
        files = render(
            args.profile,
            args.repository,
            args.accept_own_signer,
            environment,
            args.namespace,
            mode=args.mode,
            unreachable=args.unreachable,
            timeout=args.webhook_timeout,
            only=args.only_namespaces,
            label=args.namespace_label[0] if args.namespace_label else None,
            below=args.allow_below,
            images=args.allow_image,
        )
        if args.out is None:
            sys.stdout.write("---\n".join(files.values()))
        else:
            args.out.mkdir(parents=True, exist_ok=True)
            # A third file of an earlier run would still be applied with the directory.
            stale = f"verify-images-{environment}.yaml"
            if environment is not None and stale not in files:
                (args.out / stale).unlink(missing_ok=True)
            for file, text in files.items():
                (args.out / file).write_text(text, encoding="utf-8")
    except (gate_planner.PlanError, OSError) as error:
        print(f"admission_policy: {gate_planner.clean(error)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
