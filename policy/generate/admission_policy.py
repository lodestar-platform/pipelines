#!/usr/bin/env python3
"""Write the Kyverno policies that admit one project's images.

Usage: admission_policy.py --profile P --repository OWNER/REPO [--accept-own-signer] [--out DIR]
       [--environment ENV --namespace NS [--namespace NS ...]]

Without --out the policies go to stdout; with it, to verify-images.yaml and deny-image-aliases.yaml
in DIR. When the environment's level (policy/environments.yaml) is stricter than the profile, there
is a third one, verify-images-ENV.yaml, for the namespaces alone. docs/admission.md says what is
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
ENVIRONMENT_NAMES = ("preview", "dev", "qa", "production")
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


def policy(kind: str, name: str, spec: dict) -> dict:
    constraints = {
        "resourceRules": [
            {
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "operations": ["CREATE", "UPDATE"],
                "resources": ["pods", "pods/ephemeralcontainers"],
            }
        ]
    }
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
            not (own and environment == "production"),
            "--accept-own-signer is for dev and qa only, not for production",
        )
    verify, alias = names(repository)

    def head(more: str = "") -> str:
        return (
            f"# Generated by policy/generate/admission_policy.py for {repository}, profile "
            f"{profile}{', --accept-own-signer' if own else ''}{more}. Do not edit.\n"
        )

    documents = {
        "verify-images.yaml": verify_policy(profile, repository, own, verify),
        "deny-image-aliases.yaml": alias_policy(
            alias,
            f"ghcr.io/{repository.lower()}/",
            ["ghcr.io", "docker.pkg.github.com"],
            repository.lower(),
        ),
    }
    heads = dict.fromkeys(documents, head())
    if environment is not None:
        asked = level(profile, environment, load_environments())
        if asked != profile:
            name = environment_name(repository, environment)
            third = verify_policy(asked, repository, own, name, environment)
            # The API server sets this label on every namespace, and nobody can change it.
            third["spec"]["matchConstraints"]["namespaceSelector"] = {
                "matchExpressions": [
                    {
                        "key": "kubernetes.io/metadata.name",
                        "operator": "In",
                        "values": list(namespaces),
                    }
                ]
            }
            file = f"verify-images-{environment}.yaml"
            documents[file] = third
            heads[file] = head(
                f", environment {environment} at {asked}, namespaces {', '.join(namespaces)}"
            )
    return {
        file: heads[file] + yaml.dump(doc, Dumper=Dumper, sort_keys=False, width=10**6)
        for file, doc in documents.items()
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="admission_policy.py", allow_abbrev=False)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--accept-own-signer", action="store_true")
    parser.add_argument("--environment", action="append", default=[])
    parser.add_argument("--namespace", action="append", default=[])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    try:
        gate_planner.need(len(args.environment) <= 1, "one --environment in a run")
        environment = args.environment[0] if args.environment else None
        files = render(
            args.profile, args.repository, args.accept_own_signer, environment, args.namespace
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
