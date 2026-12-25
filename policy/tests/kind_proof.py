"""The cases of kind-proof.sh, which makes the cluster, the registry and Kyverno.

For each profile: its policy in the kind variant (kind_variant.py), one image per case in the test
registry, signed and attested with a throwaway key, and a server-side dry run of a Pod for it.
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


def cases(profile: str) -> list[tuple[str, str, dict, str | None]]:
    """(case, image, how it differs from a good one, the refusal or None when it is admitted)."""
    kinds = [kind for kind, _ in admission_policy.statements(profile)]
    found = [
        ("good", "backend", {}, None),
        ("no-dast-needed", "frontend", {"missing": "dast"}, None),
        ("unsigned", "backend", {"key": None}, "no signature"),
        ("other-key", "backend", {"key": "other"}, "no signature"),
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
    return found


class Proof:
    def __init__(self, args: argparse.Namespace):
        self.host, self.name, self.work = args.registry, args.name, args.work
        self.ca = args.ca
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
        done = subprocess.run(
            args, input=stdin, capture_output=True, text=True, timeout=90, check=False,
            cwd=self.work, env=self.env,
        )  # fmt: skip
        if check and done.returncode:
            raise RuntimeError(f"{' '.join(args[:3])}: {done.stderr.strip()}")
        return done

    def keys(self) -> dict[str, str]:
        for name in ("trusted", "other"):
            self.run("cosign", "generate-key-pair", "--output-key-prefix", name)
        self.run("cosign", "signing-config", "create", "--out", "signing-config.json")
        return {"platform": (self.work / "trusted.pub").read_text()}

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

    def image(self, profile: str, case: str, image: str, how: dict) -> str:
        """Push, sign and attest one case's image; its digest."""
        digest = self.push(f"{profile}/{image}", case)
        key = how.get("key", "trusted")
        if key is None:
            return digest
        ref = f"{self.host}/{profile}/{image}@{digest}"
        common = ["--yes", "--signing-config", "signing-config.json", "--key", f"{key}.key"]
        common += ["--registry-cacert", str(self.ca)]
        self.run("cosign", "sign", *common, ref)
        statements = {"provenance": ("slsaprovenance1", PROVENANCE), "sbom": ("cyclonedx", SBOM)}
        for kind, url in admission_policy.statements(profile):
            if kind != "dast" or image == "backend":
                statements[kind] = (url, {"result": "passed", "profile": profile})
        statements.pop(how.get("missing"), None)
        if "change" in how:
            kind, change = how["change"]
            url, predicate = statements[kind]
            predicate = {k: v for k, v in {**predicate, **change}.items() if v is not None}
            statements[kind] = (url, predicate)
        for url, predicate in statements.values():
            (self.work / "predicate.json").write_text(json.dumps(predicate))
            self.run(
                "cosign", "attest", *common, "--type", url, "--predicate", "predicate.json", ref
            )
        return digest

    def create(self, image: str):
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "proof", "namespace": "default"},
            "spec": {"containers": [{"name": "app", "image": image}]},
        }
        return self.run(
            "kubectl", "create", "--dry-run=server", "-o", "json", "-f", "-",
            stdin=json.dumps(pod), check=False,
        )  # fmt: skip

    def apply(self, profile: str, keys: dict[str, str]) -> str:
        """The profile's policy, ready and denying; its name."""
        files = admission_policy.render(profile, f"Proof/{profile}", False)
        document = kind_variant.variant(
            yaml.safe_load(files["verify-images.yaml"]),
            f"ghcr.io/proof/{profile}/",
            f"{self.name}/{profile}/",
            keys,
        )
        name = document["metadata"]["name"]
        end = time.monotonic() + 120
        # Kyverno checks a policy through its own webhook, which may not answer yet.
        while self.run(
            "kubectl", "apply", "-f", "-", stdin=json.dumps(document),
            check=time.monotonic() > end,
        ).returncode:  # fmt: skip
            time.sleep(2)
        self.run(
            "kubectl", "wait", f"imagevalidatingpolicy/{name}", "--timeout=60s",
            "--for=jsonpath={.status.conditionStatus.ready}=true",
        )  # fmt: skip
        # Ready is the webhook's configuration: wait until the API server calls it.
        probe = f"{self.name}/{profile}/probe@sha256:{'0' * 64}"
        while self.create(probe).returncode == 0:
            if time.monotonic() > end:
                raise RuntimeError(f"{name} never refused anything")
            time.sleep(1)
        return name


def judge(done, ref: str, digest: str, policy: str, refusal: str | None) -> str | None:
    """None when the answer is the expected one, else what came instead."""
    if refusal is None:
        if done.returncode:
            return f"refused: {done.stderr.strip()}"
        image = json.loads(done.stdout)["spec"]["containers"][0]["image"]
        return None if image == f"{ref}@{digest}" else f"admitted as {image}"
    if done.returncode == 0:
        return "admitted"
    ours = policy in done.stderr and refusal in done.stderr
    return None if ours else f"refused otherwise: {done.stderr.strip()}"


def main() -> int:
    parser = argparse.ArgumentParser()
    for flag in ("--registry", "--name"):
        parser.add_argument(flag, required=True)
    for flag in ("--ca", "--work"):
        parser.add_argument(flag, required=True, type=Path)
    proof = Proof(parser.parse_args())
    proof.wait_for_registry()
    keys = proof.keys()
    total = bad = 0
    for profile in admission_policy.gate_planner.PROFILES:
        rows = [(*row, proof.image(profile, *row[:3])) for row in cases(profile)]
        policy = proof.apply(profile, keys)
        for case, image, _, refusal, digest in rows:
            ref = f"{proof.name}/{profile}/{image}:{case}"
            wrong = judge(proof.create(ref), ref, digest, policy, refusal)
            total += 1
            bad += wrong is not None
            expected = f"refused ({refusal})" if refusal else "admitted by its digest"
            state, said = ("FAIL", wrong) if wrong else ("ok", expected)
            print(f"{state} {profile} {case}: {said}", flush=True)
    verdict = "FAILED" if bad else "PASSED"
    print(f"kind-proof: {verdict}, {total - bad} of {total} cases as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
