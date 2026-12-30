"""The cases of kind-proof.sh for the modes, the fences and Kubernetes' own rule.

Audit beside a namespace that fails closed, also while Kyverno's Service has no Pod; the namespace
label; and the registry rule with Kyverno running and at 0 replicas. It runs on an empty cluster and
removes what it applied.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable

import admission_policy
import kind_variant
import yaml

# A public image that runs and has no signature: what a Kyverno policy of the proof judges.
PUBLIC = "docker.io/library/busybox:1.37"
PUBLIC_PREFIX = "docker.io/library/"
BELOW = "registry.example/shop/"
ZERO = "sha256:" + "0" * 64
LABEL = "example.com/image-rules"
UNREACHED = "failed calling webhook"
REFUSED = "not an allowed address with a digest"
AUDIT_KEY = "validation.policy.admission.k8s.io/validation_failure"
AUDIT_LOG = "/var/log/kubernetes/audit.log"


def rule_cases(helper: str) -> list[tuple[str, dict, bool]]:
    """(case, the Pod's spec, whether Kubernetes' own rule admits it)."""

    def one(image: str) -> dict:
        return {"containers": [{"name": "app", "image": image}]}

    def volume(image: str) -> dict:
        return {**one(helper), "volumes": [{"name": "data", "image": {"reference": image}}]}

    listed = one(helper)["containers"]
    return [
        ("below-with-digest", one(f"{BELOW}app@{ZERO}"), True),
        ("below-tag-and-digest", one(f"{BELOW}app:1@{ZERO}"), True),
        ("listed-helper", one(helper), True),
        ("other-registry", one(PUBLIC), False),
        ("other-registry-with-digest", one(f"quay.io/shop/app@{ZERO}"), False),
        ("no-registry", one("nginx"), False),
        ("below-without-digest", one(f"{BELOW}app:1"), False),
        ("longer-name", one(f"registry.example/shopping/app@{ZERO}"), False),
        (
            "init-container",
            {"initContainers": [{"name": "init", "image": PUBLIC}], "containers": listed},
            False,
        ),
        ("image-volume", volume(PUBLIC), False),
        ("image-volume-below", volume(f"{BELOW}data@{ZERO}"), True),
    ]


def matches(selector: dict | None, labels: dict[str, str]) -> bool:
    """A webhook's namespaceSelector against a namespace's labels."""
    selector = selector or {}
    if any(labels.get(k) != v for k, v in selector.get("matchLabels", {}).items()):
        return False
    tests = {
        "In": lambda found, values: found in values,
        "NotIn": lambda found, values: found not in values,
        "Exists": lambda found, values: found is not None,
        "DoesNotExist": lambda found, values: found is None,
    }
    return all(
        tests[one["operator"]](labels.get(one["key"]), one.get("values", []))
        for one in selector.get("matchExpressions", [])
    )


class Modes:
    def __init__(self, proof, tally, keys: dict[str, str], cluster: str):
        self.proof, self.tally, self.keys, self.cluster = proof, tally, keys, cluster
        self.applied: list[dict] = []

    def kubectl(self, *args: str, stdin: str | None = None, check: bool = True):
        return self.proof.run("kubectl", *args, stdin=stdin, check=check)

    def say(self, case: str, wrong: str | None, expected: str) -> None:
        self.tally.count("modes", case, expected, wrong)

    def until(self, what: str, test: Callable[[], object], seconds: int = 90):
        end = time.monotonic() + seconds
        while not (found := test()):
            if time.monotonic() > end:
                raise RuntimeError(f"waited {seconds} s for {what}")
            time.sleep(2)
        return found

    def pod(self, namespace: str, name: str, image: str):
        spec = {"containers": [{"name": "app", "image": image, "command": ["sleep", "3600"]}]}
        return self.proof.create(spec, name, dry_run=False, namespace=namespace)

    def starts(self, namespace: str, name: str, image: str) -> str | None:
        """None when the Pod is made and gets Ready."""
        done = self.pod(namespace, name, image)
        if done.returncode:
            return f"refused: {done.stderr.strip()}"
        ready = ["wait", "-n", namespace, f"pod/{name}", "--for=condition=Ready", "--timeout=80s"]
        return None if self.kubectl(*ready, check=False).returncode == 0 else "does not get Ready"

    def apply(self, document: dict) -> None:
        def applied():
            done = self.kubectl("apply", "-f", "-", stdin=json.dumps(document), check=False)
            return done.returncode == 0

        self.until(f"apply of {document['metadata']['name']}", applied)
        self.applied.append(document)

    def policies(self, repository: str, prefix: str, **options) -> list[str]:
        """The policies of one run, with the images of `ghcr.io/proof/...` moved to `prefix`; the
        names of the two Kyverno policies, ready."""
        profile = options.pop("profile", "lite")
        environment = options.pop("environment", None)
        namespaces = options.pop("namespaces", [])
        files = admission_policy.render(
            profile, f"Proof/{repository}", False, environment, namespaces, **options
        )
        names = []
        for text in files.values():
            document = yaml.safe_load(text)
            if document["kind"] == "ImageValidatingPolicy":
                document = kind_variant.variant(
                    document, f"ghcr.io/proof/{repository}/", prefix, self.keys
                )
            self.apply(document)
            name = document["metadata"]["name"]
            resource = f"{document['kind'].lower()}.policies.kyverno.io/{name}"
            ready = "--for=jsonpath={.status.conditionStatus.ready}=true"
            self.kubectl("wait", resource, ready, "--timeout=60s")
            self.until(f"the webhook of {name}", lambda name=name: self.hooks(name))
            names.append(name)
        return names

    def hooks(self, policy: str = "") -> list[dict]:
        """Kyverno's webhooks for Pods, those of `policy` or all."""
        found = []
        kinds = "validatingwebhookconfigurations,mutatingwebhookconfigurations"
        for item in json.loads(self.kubectl("get", kinds, "-o", "json").stdout)["items"]:
            for hook in item.get("webhooks", []):
                resources = [r for rule in hook.get("rules", []) for r in rule["resources"]]
                path = hook["clientConfig"].get("service", {}).get("path", "")
                if not any(r.startswith(("pods", "*")) for r in resources):
                    continue
                if policy and not path.endswith(f"/{policy}"):
                    continue
                found.append(
                    {
                        "kind": item["kind"],
                        "name": hook["name"],
                        "path": path,
                        "failurePolicy": hook["failurePolicy"],
                        "timeout": hook["timeoutSeconds"],
                        "namespaces": hook.get("namespaceSelector"),
                        "objects": hook.get("objectSelector"),
                    }
                )
        return found

    def events(self, namespace: str, pod: str) -> list[str]:
        found = json.loads(self.kubectl("get", "events", "-n", namespace, "-o", "json").stdout)
        return [
            one["message"]
            for one in found["items"]
            if one["reason"] == "PolicyViolation" and one["involvedObject"]["name"] == pod
        ]

    def admission(self, *args: str) -> None:
        self.kubectl("-n", "kyverno", *args, "deployment/kyverno-admission-controller")

    def admission_pods(self) -> str:
        label = "app.kubernetes.io/component=admission-controller"
        return self.kubectl("-n", "kyverno", "get", "pods", "-l", label, "-o", "name").stdout

    def selector(self, value: str | None) -> None:
        patch = json.dumps({"spec": {"selector": {"proof/none": value}}})
        self.kubectl(
            "-n", "kyverno", "patch", "service", "kyverno-svc", "--type", "merge", "-p", patch
        )

    def cut_off(self) -> None:
        """The webhooks stay, their Service has no Pod. The Pod is replaced, because a connection
        that the API server holds would still reach the old one."""
        self.selector("x")
        label = "app.kubernetes.io/component=admission-controller"
        self.kubectl(
            "-n", "kyverno", "delete", "pod", "-l", label, "--force", "--grace-period=0"
        )  # fmt: skip
        self.admission("rollout", "status", "--timeout=150s")
        time.sleep(5)


def kyverno_cases(modes: Modes) -> None:
    proof = modes.proof
    audit = modes.policies(
        "modes", PUBLIC_PREFIX, environment="dev", namespaces=["mode-audit"],
        only=True, mode="audit",
    )  # fmt: skip
    modes.policies(
        "closed", PUBLIC_PREFIX, environment="dev", namespaces=["mode-closed"], only=True
    )
    signed_prefix = f"{proof.name}/signed/"
    modes.policies(
        "signed", signed_prefix, environment="dev", namespaces=["mode-signed"],
        only=True, mode="audit",
    )  # fmt: skip

    # a. What Kyverno really wrote.
    labels = {"kubernetes.io/metadata.name": "mode-audit"}
    # A webhook with an object selector of its own (Kyverno's, for what it generated) is not one for
    # a Pod without labels.
    covering = [
        hook
        for hook in modes.hooks()
        if matches(hook["namespaces"], labels) and matches(hook["objects"], {})
    ]
    for hook in modes.hooks():
        print(f"  webhook: {json.dumps(hook)}", flush=True)
    closed = [hook for hook in covering if hook["failurePolicy"] != "Ignore"]
    wrong = f"fail closed: {closed}" if closed else None
    for name in audit:
        mine = [hook for hook in covering if hook["path"].endswith(f"/{name}")]
        if not mine or any(hook["timeout"] != 5 for hook in mine):
            wrong = wrong or f"webhooks of {name}: {mine}"
    modes.say("audit-webhooks", wrong, "none that fails closed covers the namespace, 5 s")

    # c. The image stays, and the audit names what would be refused.
    wrong = modes.starts("mode-audit", "up", PUBLIC)
    if not wrong:
        image = modes.kubectl(
            "-n", "mode-audit", "get", "pod", "up", "-o", "jsonpath={.spec.containers[0].image}"
        ).stdout
        wrong = None if image == PUBLIC else f"the image became {image}"
    modes.say("audit-image-unchanged", wrong, "starts, the image as it was written")
    said = modes.until("the event of the unsigned image", lambda: modes.events("mode-audit", "up"))
    print(f"  event: {said[0]}", flush=True)
    wrong = None if any("no signature" in one for one in said) else said[0]
    modes.say("audit-event", wrong, "a PolicyViolation event on the Pod: no signature")

    # A signed image by tag must not be reported.
    for case, how in (("good", {}), ("unsigned", {"key": None})):
        proof.image("signed", "lite", case, "backend", how)
        image = f"{signed_prefix}backend:{case}"
        done = modes.pod("mode-signed", case, image)
        found = modes.kubectl(
            "-n", "mode-signed", "get", "pod", case, "-o", "jsonpath={.spec.containers[0].image}"
        ).stdout
        wrong = None if done.returncode == 0 and found == image else f"{done.stderr} {found}"
        modes.say(f"audit-signed-registry-{case}", wrong, "admitted, the image as it was written")
    modes.until("the event", lambda: modes.events("mode-signed", "unsigned"))
    time.sleep(10)
    good = modes.events("mode-signed", "good")
    modes.say("audit-good-tag-not-reported", f"reported: {good}" if good else None, "no event")

    # b. Kyverno's Service without a Pod: the webhooks stay.
    modes.cut_off()
    try:
        before = modes.hooks(audit[0])
        refused = modes.pod("mode-closed", "cut", PUBLIC)
        started = modes.starts("mode-audit", "cut", PUBLIC)
        wrong = None if before else "the webhooks are gone"
        modes.say("cut-webhooks-stay", wrong, "the webhooks are still registered")
        ok = refused.returncode != 0 and UNREACHED in refused.stderr
        wrong = None if ok else f"not refused by the webhook: {refused.stderr.strip()}"
        modes.say("cut-closed-namespace", wrong, "refused: failed calling webhook")
        modes.say("cut-audit-namespace", started, "the Pod starts")
    finally:
        modes.selector(None)
        time.sleep(10)

    # e. The label is the second fence: here the rules are cluster-wide but for the label.
    modes.policies("label", PUBLIC_PREFIX, label=f"{LABEL}=on")
    spec = {"containers": [{"name": "app", "image": PUBLIC}]}
    modes.until(
        "the labelled namespace to refuse",
        lambda: proof.create(spec, namespace="mode-labelled").returncode != 0,
    )
    done = proof.create(spec, namespace="mode-labelled")
    wrong = None if "no signature" in done.stderr else f"{done.returncode} {done.stderr}"
    modes.say("label-on", wrong, "refused: no signature")
    modes.say("label-off", modes.starts("mode-unlabelled", "free", PUBLIC), "the Pod starts")


def rule_file(environment: str, namespace: str, helper: str, mode: str) -> list[dict]:
    files = admission_policy.render(
        "lite", "Proof/rule", False, environment, [namespace],
        only=True, mode=mode, below=[BELOW], images=[helper],
    )  # fmt: skip
    return list(yaml.safe_load_all(files[f"allow-images-{environment}.yaml"]))


def enforce_cases(modes: Modes, helper: str, when: str) -> None:
    proof = modes.proof
    for case, spec, admitted in rule_cases(helper):
        done = proof.create(spec, namespace="mode-rule")
        if admitted:
            wrong = f"refused: {done.stderr.strip()}" if done.returncode else None
        else:
            ok = done.returncode != 0 and REFUSED in done.stderr
            wrong = None if ok else f"{done.returncode} {done.stderr.strip()}"
        modes.say(f"{case} ({when})", wrong, "admitted" if admitted else "refused")
    done = modes.kubectl(
        "-n", "mode-rule", "debug", "helper", f"--image={PUBLIC}", "--attach=false", check=False
    )
    ok = done.returncode != 0 and REFUSED in done.stderr
    wrong = None if ok else f"{done.returncode} {done.stderr.strip()}"
    modes.say(f"ephemeral-container ({when})", wrong, "refused")
    done = modes.kubectl(
        "-n", "mode-rule", "set", "image", "pod/helper", f"app={PUBLIC}", check=False
    )
    wrong = None if REFUSED in done.stderr else f"{done.returncode} {done.stderr.strip()}"
    modes.say(f"changed-image ({when})", wrong, "refused")
    again = f"proof={when.replace(' ', '-')}"
    done = modes.kubectl(
        "-n", "mode-rule", "label", "pod", "older", again, "--overwrite", check=False
    )
    wrong = f"refused: {done.stderr.strip()}" if done.returncode else None
    modes.say(f"label-of-an-older-pod ({when})", wrong, "admitted")


def native_cases(modes: Modes, helper: str) -> None:
    proof = modes.proof
    # A Pod from before the rule, with an image that the rule refuses.
    if wrong := modes.starts("mode-rule", "older", PUBLIC):
        raise RuntimeError(f"the Pod from before the rule: {wrong}")
    for document in rule_file("qa", "mode-rule", helper, "enforce"):
        modes.apply(document)
    bad = {"containers": [{"name": "app", "image": PUBLIC}]}
    modes.until(
        "the rule to refuse",
        lambda: proof.create(bad, namespace="mode-rule").returncode != 0,
    )
    modes.say("listed-helper-runs", modes.starts("mode-rule", "helper", helper), "starts")
    enforce_cases(modes, helper, "Kyverno running")

    # A Deployment is accepted; its Pods are refused.
    made = modes.kubectl(
        "-n", "mode-rule", "create", "deployment", "web", f"--image={PUBLIC}", check=False
    )

    def failed():
        found = modes.kubectl("-n", "mode-rule", "get", "events", "-o", "json").stdout
        return any(
            one["reason"] == "FailedCreate" and REFUSED in one["message"]
            for one in json.loads(found)["items"]
        )

    wrong = f"refused: {made.stderr}" if made.returncode else None
    modes.until("FailedCreate", failed)
    modes.say("deployment", wrong, "accepted, its ReplicaSet gets FailedCreate")

    modes.admission("scale", "--replicas=0")
    try:
        modes.until("Kyverno to stop", lambda: not modes.admission_pods())
        time.sleep(5)
        left = modes.hooks()
        print(f"  Kyverno's Pod webhooks at 0 replicas: {len(left)}", flush=True)
        enforce_cases(modes, helper, "Kyverno at 0")
    finally:
        modes.admission("scale", "--replicas=1")
        modes.admission("rollout", "status", "--timeout=150s")

    for document in rule_file("preview", "mode-rule-audit", helper, "audit"):
        modes.apply(document)

    def warned():
        done = proof.create(bad, namespace="mode-rule-audit")
        return done if REFUSED in done.stderr else None

    done = modes.until("the warning", warned)
    wrong = None if done.returncode == 0 and "Warning:" in done.stderr else done.stderr
    modes.say("audit-warns-only", wrong, "admitted with a warning")
    wrong = modes.starts("mode-rule-audit", "audited", PUBLIC)
    modes.say("audit-pod-starts", wrong, "starts")

    def logged():
        log = modes.proof.run(
            "docker", "exec", f"{modes.cluster}-control-plane", "cat", AUDIT_LOG
        ).stdout
        for line in log.splitlines():
            entry = json.loads(line)
            of = entry.get("objectRef", {})
            if of.get("namespace") == "mode-rule-audit" and AUDIT_KEY in entry.get(
                "annotations", {}
            ):
                return entry
        return None

    entry = modes.until("the audit annotation", logged)
    print(f"  audit annotation: {entry['annotations'][AUDIT_KEY]}", flush=True)
    modes.say("audit-annotation", None, f"the audit log has {AUDIT_KEY}")


def prove(proof, tally, keys: dict[str, str], cluster: str) -> None:
    modes = Modes(proof, tally, keys, cluster)
    namespaces = [
        f"mode-{one}"
        for one in ("audit", "closed", "signed", "labelled", "unlabelled", "rule", "rule-audit")
    ]
    for one in namespaces:
        modes.kubectl("create", "namespace", one)
        modes.until(
            "the service account",
            lambda one=one: (
                modes.kubectl("-n", one, "get", "sa", "default", check=False).returncode == 0
            ),
        )
    modes.kubectl("label", "namespace", "mode-labelled", f"{LABEL}=on")
    # The digest of the public image, as the node pulled it: the "helper" of the list.
    if wrong := modes.starts("mode-unlabelled", "digest", PUBLIC):
        raise RuntimeError(f"{PUBLIC}: {wrong}")
    helper = modes.kubectl(
        "-n", "mode-unlabelled", "get", "pod", "digest",
        "-o", "jsonpath={.status.containerStatuses[0].imageID}",
    ).stdout  # fmt: skip
    kyverno_cases(modes)
    native_cases(modes, helper)
    for document in modes.applied:
        modes.kubectl("delete", "-f", "-", stdin=json.dumps(document))
    modes.kubectl("delete", "namespace", *namespaces, "--wait=false")
