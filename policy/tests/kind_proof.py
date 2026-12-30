"""The cases of kind-proof.sh, which makes the cluster, the registry and Kyverno.

For each profile: its policy in the kind variant (kind_variant.py), one image per case in the test
registry, signed and attested with a throwaway key, and a server-side dry run of a Pod for it.
Then, for a project of each profile, the policies of the environments, in a namespace for each.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "generate")]
import admission_policy  # noqa: E402
import kind_modes  # noqa: E402
import kind_variant  # noqa: E402

MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
PROVENANCE = {
    "buildDefinition": {"buildType": "https://example.invalid/proof", "externalParameters": {}},
    "runDetails": {"builder": {"id": "https://example.invalid/proof"}},
}
SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
# The profile that a "weak" statement names; lite has none below it, so it gets another one.
WEAKER = {"lite": "standard", "standard": "lite", "production": "standard"}
# A case whose answer is not known beforehand: it is reported and never fails the run.
OBSERVE = "observe"
# The path of the images of the round with --accept-own-signer.
OWN = "own-signer"
FOREIGN_IMAGE = "docker.io/library/busybox:1.37"
NO_SIGNATURE = "no signature"
VOLUME = "is mounted as a volume"
SPELLING = "use the lowercase image name"
# The environments that the proof names, each with the namespace proof-<environment>.
PLACES = ("dev", "qa", "prod")


def cases(profile: str) -> list[tuple[str, str, dict, str | None]]:
    """(case, image, how it differs from a good one, the refusal or None when it is admitted)."""
    kinds = [kind for kind, _ in admission_policy.statements(profile)]
    found = [
        ("good", "backend", {}, None),
        ("no-dast-needed", "frontend", {"missing": "dast"}, None),
        ("unsigned", "backend", {"key": None}, NO_SIGNATURE),
        ("other-key", "backend", {"key": "other"}, NO_SIGNATURE),
        ("no-provenance", "backend", {"missing": "provenance"}, "no provenance statement"),
        ("no-sbom", "backend", {"missing": "sbom"}, "no SBOM statement"),
    ]
    for kind in kinds:
        found += [
            (f"missing-{kind}", "backend", {"missing": kind}, f"no {kind} statement"),
            (
                f"failed-{kind}",
                "backend",
                {"change": (kind, {"result": "failed"})},
                f"the {kind} statement does not say passed",
            ),
        ]
    one = "the test-summary statement"
    for case, change, says in (
        ("weak-profile", {"profile": WEAKER[profile]}, f"is not of the profile {profile}"),
        ("candidate", {"candidate": True}, "was made with a candidate of the CI"),
        ("no-result-field", {"result": None}, "does not say passed"),
        ("no-profile-field", {"profile": None}, f"is not of the profile {profile}"),
    ):
        found.append((case, "backend", {"change": ("test-summary", change)}, f"{one} {says}"))
    if profile != "standard":
        return found
    scan = "the vulnerability-scan statement"
    for case, change, says in (
        ("weak-profile-scan", {"profile": "lite"}, "is not of the profile standard"),
        ("candidate-scan", {"candidate": True}, "was made with a candidate of the CI"),
        ("no-result-field-scan", {"result": None}, "does not say passed"),
    ):
        how = {"change": ("vulnerability-scan", change)}
        found.append((case, "backend", how, f"{scan} {says}"))
    foreign = {"extra": ("test-summary", {"result": "failed"})}
    found.append(("foreign-failed-statement", "backend", foreign, None))
    found.append(("no-signature", "backend", {"unsigned": True}, OBSERVE))
    return found


def own_signer_cases() -> list[tuple[str, str, dict, str | None]]:
    """With --accept-own-signer, profile production: the project's own build needs a signature and
    provenance and nothing else; whatever it did not make still needs everything."""
    own = {"key": "own", "only": ["provenance"]}
    failed = ("licences", {"result": "failed"})
    return [
        ("own", "backend", own, None),
        ("own-no-provenance", "backend", {"key": "own", "only": []}, NO_SIGNATURE),
        ("other-key", "backend", {"key": "other"}, NO_SIGNATURE),
        ("unsigned", "backend", {"key": None}, NO_SIGNATURE),
        ("platform", "backend", {}, None),
        ("platform-no-sbom", "backend", {"missing": "sbom"}, "no SBOM statement"),
        ("platform-only-provenance", "backend", {"only": ["provenance"]}, "no SBOM statement"),
        (
            "platform-failed-licences",
            "backend",
            {"change": failed},
            "the licences statement does not say passed",
        ),
    ]


def environment_cases() -> list[tuple[str, str, str, str | None]]:
    """(the project's profile, where, the image, the refusal or None). `default` is a namespace
    that no option names: the project's own level holds there."""
    floors = admission_policy.load_environments()
    found = []
    for profile in admission_policy.gate_planner.PROFILES:
        for place in (*PLACES, "default"):
            asked = profile
            if place != "default":
                asked = admission_policy.level(profile, place, floors)
            refusal = None if asked == profile else admission_policy.hint(place, asked)
            found.append((profile, place, "good", refusal))
            found.append((profile, place, "unsigned", NO_SIGNATURE))
    return found


def own_signer_pods(registry: str) -> list[tuple[str, list[str], str | None]]:
    """(case, the images of one Pod, the refusal or None): the exception is per image."""
    image = f"{registry}/{OWN}/backend:"
    return [
        ("own-and-platform", [f"{image}own", f"{image}platform"], None),
        ("own-and-unsigned", [f"{image}own", f"{image}unsigned"], NO_SIGNATURE),
        ("own-and-platform-no-sbom", [f"{image}own", f"{image}platform-no-sbom"], "no SBOM"),
    ]


def container(name: str, image: str) -> dict:
    return {"name": name, "image": image}


def pod_cases(registry: str, digest: str) -> list[tuple[str, dict, str | None, bool]]:
    """(case, the Pod's spec, the refusal or None, whether the second policy is the one to refuse).

    They use the images `good` and `unsigned` of the profile standard; `digest` is that of `good`.
    """
    host, _, port = registry.partition(":")
    good = f"{registry}/standard/backend:good"
    unsigned = f"{registry}/standard/backend:unsigned"
    app = container("app", good)

    def volume(image: str) -> dict:
        return {"containers": [app], "volumes": [{"name": "data", "image": {"reference": image}}]}

    return [
        (
            "unsigned-init-container",
            {"initContainers": [container("init", unsigned)], "containers": [app]},
            NO_SIGNATURE,
            False,
        ),
        (
            "good-and-unsigned",
            {"containers": [app, container("side", unsigned)]},
            NO_SIGNATURE,
            False,
        ),
        ("tag-and-digest", {"containers": [container("app", f"{good}@{digest}")]}, None, False),
        (
            "alias-port",
            {"containers": [container("app", f"{host}:0{port}/standard/backend:good")]},
            SPELLING,
            True,
        ),
        (
            "alias-capitals",
            {"containers": [container("app", f"{host.upper()}:{port}/standard/backend:good")]},
            SPELLING,
            True,
        ),
        ("volume-of-the-project", volume(good), VOLUME, True),
        ("volume-foreign", volume(FOREIGN_IMAGE), None, False),
    ]


class Proof:
    def __init__(self, args: argparse.Namespace):
        self.host, self.name, self.work = args.registry, args.name, args.work
        self.ca, self.cluster = args.ca, args.cluster
        self.tls = ssl.create_default_context(cafile=str(args.ca))
        # cosign reaches the registry on the loopback and nothing else (a closed proxy port).
        self.env = {
            **os.environ,
            "HOME": str(self.work / "home"),
            "COSIGN_PASSWORD": secrets.token_urlsafe(24),
            "HTTPS_PROXY": "http://127.0.0.1:9",
            "HTTP_PROXY": "http://127.0.0.1:9",
            "NO_PROXY": "127.0.0.1",
        }
        (self.work / "home").mkdir()

    def run(self, *args: str, stdin: str | None = None, check: bool = True):
        # Every kubectl call names the throwaway cluster.
        if args[0] == "kubectl":
            args = ("kubectl", "--context", f"kind-{self.cluster}", *args[1:])
        done = subprocess.run(
            args, input=stdin, capture_output=True, text=True, timeout=90, check=False,
            cwd=self.work, env=self.env,
        )  # fmt: skip
        if check and done.returncode:
            raise RuntimeError(f"{' '.join(args[:5])}: {done.stderr.strip()}")
        return done

    def keys(self) -> dict[str, str]:
        for name in ("trusted", "own", "other"):
            self.run("cosign", "generate-key-pair", "--output-key-prefix", name)
        self.run("cosign", "signing-config", "create", "--out", "signing-config.json")
        return {
            "platform": (self.work / "trusted.pub").read_text(),
            "own": (self.work / "own.pub").read_text(),
        }

    def send(self, method: str, url: str, data: bytes | None, kind: str):
        request = urllib.request.Request(url, data, {"Content-Type": kind}, method=method)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self.tls)
        )
        with opener.open(request, timeout=30) as answer:
            return answer.headers

    def wait_for_registry(self) -> None:
        end = time.monotonic() + 60
        while True:
            try:
                self.send("GET", f"https://{self.host}/v2/", None, "application/json")
                return
            except OSError:
                if time.monotonic() > end:
                    raise
                time.sleep(1)

    def push(self, repository: str, tag: str) -> str:
        """An image without layers, its own by its label: enough for a dry run."""
        config = json.dumps(
            {
                "architecture": "amd64",
                "os": "linux",
                "config": {"Labels": {"case": f"{repository}:{tag}"}},
                "rootfs": {"type": "layers", "diff_ids": []},
            }
        ).encode()
        digest = "sha256:" + hashlib.sha256(config).hexdigest()
        base = f"https://{self.host}/v2/{repository}"
        where = self.send("POST", f"{base}/blobs/uploads/", b"", "application/octet-stream")
        url = urllib.parse.urljoin(base, where["Location"])
        url += ("&" if "?" in url else "?") + f"digest={digest}"
        self.send("PUT", url, config, "application/octet-stream")
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": MANIFEST,
                "config": {"mediaType": CONFIG, "digest": digest, "size": len(config)},
                "layers": [],
            }
        ).encode()
        self.send("PUT", f"{base}/manifests/{tag}", manifest, MANIFEST)
        return "sha256:" + hashlib.sha256(manifest).hexdigest()

    def image(self, path: str, profile: str, case: str, image: str, how: dict) -> str:
        """Push, sign and attest one case's image below `path`; its digest."""
        digest = self.push(f"{path}/{image}", case)
        key = how.get("key", "trusted")
        if key is None:
            return digest
        ref = f"{self.host}/{path}/{image}@{digest}"
        common = ["--yes", "--signing-config", "signing-config.json", "--key", f"{key}.key"]
        common += ["--registry-cacert", str(self.ca)]
        if not how.get("unsigned"):
            self.run("cosign", "sign", *common, ref)
        statements = {"provenance": ("slsaprovenance1", PROVENANCE), "sbom": ("cyclonedx", SBOM)}
        for kind, url in admission_policy.statements(profile):
            if kind != "dast" or image == "backend":
                statements[kind] = (url, {"result": "passed", "profile": profile})
        statements.pop(how.get("missing"), None)
        if "only" in how:
            statements = {kind: statements[kind] for kind in how["only"]}
        if "change" in how:
            kind, change = how["change"]
            url, predicate = statements[kind]
            predicate = {k: v for k, v in {**predicate, **change}.items() if v is not None}
            statements[kind] = (url, predicate)
        for url, predicate in statements.values():
            self.attest(common, url, predicate, ref)
        if "extra" in how:
            kind, change = how["extra"]
            url, predicate = statements[kind]
            common[common.index(f"{key}.key")] = "other.key"
            self.attest(common, url, {**predicate, **change}, ref)
        return digest

    def attest(self, common: list[str], url: str, predicate: dict, ref: str) -> None:
        (self.work / "predicate.json").write_text(json.dumps(predicate))
        self.run("cosign", "attest", *common, "--type", url, "--predicate", "predicate.json", ref)

    def create(
        self, spec: dict, name: str = "proof", dry_run: bool = True, namespace: str = "default"
    ):
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": namespace},
            "spec": spec,
        }
        flags = ["--dry-run=server"] if dry_run else []
        return self.run(
            "kubectl", "create", *flags, "-o", "json", "-f", "-",
            stdin=json.dumps(pod), check=False,
        )  # fmt: skip

    def label(self, name: str):
        return self.run("kubectl", "label", "pod", name, "proof=again", check=False)

    def add_ephemeral(self, name: str, image: str):
        """A server-side dry run of `kubectl debug`: the Pod's ephemeralcontainers subresource."""
        pod = json.loads(self.run("kubectl", "get", "pod", name, "-o", "json").stdout)
        pod["spec"]["ephemeralContainers"] = [container("debug", image)]
        (self.work / "ephemeral.json").write_text(json.dumps(pod))
        path = f"/api/v1/namespaces/default/pods/{name}/ephemeralcontainers?dryRun=All"
        return self.run("kubectl", "replace", "--raw", path, "-f", "ephemeral.json", check=False)

    def ready(self, document: dict, probe: str, namespace: str = "default") -> str:
        """Apply a policy and wait until it refuses `probe` in `namespace`; its name."""
        name = document["metadata"]["name"]
        resource = f"{document['kind'].lower()}.policies.kyverno.io/{name}"
        end = time.monotonic() + 120
        # Kyverno checks a policy through its own webhook, which may not answer yet.
        while self.run(
            "kubectl", "apply", "-f", "-", stdin=json.dumps(document),
            check=time.monotonic() > end,
        ).returncode:  # fmt: skip
            time.sleep(2)
        self.run(
            "kubectl", "wait", resource, "--timeout=60s",
            "--for=jsonpath={.status.conditionStatus.ready}=true",
        )  # fmt: skip
        # Ready is the webhook's configuration: wait until the API server calls it.
        spec = {"containers": [container("app", probe)]}
        while self.create(spec, namespace=namespace).returncode == 0:
            if time.monotonic() > end:
                raise RuntimeError(f"{name} never refused anything")
            time.sleep(1)
        return name

    def apply(self, path: str, profile: str, keys: dict[str, str]) -> tuple[str, str]:
        """The two policies for the images below `path`, ready and refusing; their names."""
        files = admission_policy.render(profile, f"Proof/{path}", path == OWN)
        verify = self.verify_ready(files["verify-images.yaml"], path, keys)
        name = yaml.safe_load(files["deny-image-aliases.yaml"])["metadata"]["name"]
        host, _, port = self.name.partition(":")
        alias = self.ready(
            kind_variant.alias(name, self.name, path), f"{host}:0{port}/{path}/probe"
        )
        return verify, alias

    def verify_ready(
        self, text: str, path: str, keys: dict[str, str], namespace: str = "default"
    ) -> str:
        """An image policy in the kind variant, ready and refusing in `namespace`; its name."""
        document = kind_variant.variant(
            yaml.safe_load(text), f"ghcr.io/proof/{path}/", f"{self.name}/{path}/", keys
        )
        probe = f"{self.name}/{path}/probe@sha256:{'0' * 64}"
        return self.ready(document, probe, namespace)


def judge(done, image: str, policy: str, refusal: str | None) -> str | None:
    """None when the answer is the expected one, else what came instead.

    `image` is what the first container of an admitted Pod must then name.
    """
    if refusal == OBSERVE:
        return None
    if refusal is None:
        if done.returncode:
            return f"refused: {done.stderr.strip()}"
        found = json.loads(done.stdout)["spec"]["containers"][0]["image"]
        return None if found == image else f"admitted as {found}"
    if done.returncode == 0:
        return "admitted"
    ours = policy in done.stderr and refusal in done.stderr
    return None if ours else f"refused otherwise: {done.stderr.strip()}"


class Tally:
    total = bad = 0

    def report(self, profile: str, case: str, done, refusal: str | None, wrong: str | None):
        if refusal == OBSERVE:
            said = "admitted" if done.returncode == 0 else f"refused: {done.stderr.strip()}"
            print(f"NOTE {profile} {case}: {said} (reported, not judged)", flush=True)
            return
        self.count(profile, case, f"refused ({refusal})" if refusal else "admitted", wrong)

    def count(self, profile: str, case: str, expected: str, wrong: str | None):
        self.total += 1
        self.bad += wrong is not None
        state, said = ("FAIL", wrong) if wrong else ("ok", expected)
        print(f"{state} {profile} {case}: {said}", flush=True)


def prove_pods(proof: Proof, tally: Tally, verify: str, alias: str, digest: str) -> None:
    """The cases of the profile standard that are more than one image in one Pod."""
    good = f"{proof.name}/standard/backend:good"
    pinned = f"{good}@{digest}"
    for case, spec, refusal, second in pod_cases(proof.name, digest):
        done = proof.create(spec)
        wrong = judge(done, pinned, alias if second else verify, refusal)
        tally.report("standard", case, done, refusal, wrong)
    # A Pod that exists: it need not run, its image has no layers.
    live = proof.create({"containers": [container("app", good)]}, "live", dry_run=False)
    wrong = judge(live, pinned, verify, None)
    tally.report("standard", "live-pod", live, None, wrong)
    if wrong:
        return
    done = proof.label("live")
    wrong = f"refused: {done.stderr.strip()}" if done.returncode else None
    tally.report("standard", "label-update", done, None, wrong)
    done = proof.add_ephemeral("live", f"{proof.name}/standard/backend:unsigned")
    wrong = judge(done, pinned, verify, NO_SIGNATURE)
    tally.report("standard", "unsigned-ephemeral-container", done, NO_SIGNATURE, wrong)


def prove_environments(proof: Proof, tally: Tally, keys: dict[str, str]) -> None:
    for place in PLACES:
        proof.run("kubectl", "create", "namespace", f"proof-{place}")
    for profile in admission_policy.gate_planner.PROFILES:
        path = f"env-{profile}"
        digests = {
            case: proof.image(path, profile, case, "backend", how)
            for case, how in (("good", {}), ("unsigned", {"key": None}))
        }
        # The environments' policies first: only they can refuse their probes until the
        # cluster-wide ones are there.
        named = {}
        for place in PLACES:
            namespace = f"proof-{place}"
            files = admission_policy.render(profile, f"Proof/{path}", False, place, [namespace])
            if text := files.get(f"verify-images-{place}.yaml"):
                named[place] = proof.verify_ready(text, path, keys, namespace)
        verify, _ = proof.apply(path, profile, keys)
        for of, place, case, refusal in environment_cases():
            if of != profile:
                continue
            namespace = place if place == "default" else f"proof-{place}"
            ref = f"{proof.name}/{path}/backend:{case}"
            done = proof.create({"containers": [container("app", ref)]}, namespace=namespace)
            policy = verify
            if refusal == NO_SIGNATURE:
                policy = "verify-images-"  # in a named namespace either image policy may answer
            elif refusal:
                policy = named[place]
            wrong = judge(done, f"{ref}@{digests[case]}", policy, refusal)
            tally.report(path, f"{case} in {place}", done, refusal, wrong)


def main() -> int:
    parser = argparse.ArgumentParser()
    for flag in ("--registry", "--name", "--cluster"):
        parser.add_argument(flag, required=True)
    for flag in ("--ca", "--work"):
        parser.add_argument(flag, required=True, type=Path)
    proof = Proof(parser.parse_args())
    proof.wait_for_registry()
    keys = proof.keys()
    tally = Tally()
    # First: it needs a cluster without other policies.
    kind_modes.prove(proof, tally, keys, proof.cluster)
    rounds = [(name, name, cases(name)) for name in admission_policy.gate_planner.PROFILES]
    for path, profile, wanted in [*rounds, (OWN, "production", own_signer_cases())]:
        rows = [(*row, proof.image(path, profile, *row[:3])) for row in wanted]
        verify, alias = proof.apply(path, profile, keys)
        for case, image, _, refusal, digest in rows:
            ref = f"{proof.name}/{path}/{image}:{case}"
            done = proof.create({"containers": [container("app", ref)]})
            tally.report(path, case, done, refusal, judge(done, f"{ref}@{digest}", verify, refusal))
        if path == OWN:
            digests = {case: digest for case, *_, digest in rows}
            for case, images, refusal in own_signer_pods(proof.name):
                done = proof.create(
                    {"containers": [container(f"c{n}", ref) for n, ref in enumerate(images)]}
                )
                first = f"{images[0]}@{digests['own']}"
                tally.report(path, case, done, refusal, judge(done, first, verify, refusal))
        if path == "standard":
            good = next(digest for case, *_, digest in rows if case == "good")
            prove_pods(proof, tally, verify, alias, good)
    prove_environments(proof, tally, keys)
    verdict = "FAILED" if tally.bad else "PASSED"
    print(f"kind-proof: {verdict}, {tally.total - tally.bad} of {tally.total} cases as expected")
    return 1 if tally.bad else 0


if __name__ == "__main__":
    sys.exit(main())
