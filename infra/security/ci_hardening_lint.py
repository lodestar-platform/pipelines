#!/usr/bin/env python3
"""CI-hardening lint for this repo's GitHub workflows.

The pipeline that builds the software is its own attack surface, so the workflows are linted for the
controls that protect them. Scans ``.github/workflows/*.{yml,yaml}`` and
``.github/actions/*/action.{yml,yaml}``.

Output: one line per finding, ``file:line: CHECK-ID message``, then a summary. Exit 1 on any
finding, 0 when clean, 2 on a usage or parse error (``file:line: parse-error ...``). ``--json``
prints a structured report instead; ``--json-file PATH`` keeps the human report on stdout and
writes the structured one to PATH (used by ``check-ci-hardening.sh``).

Checks (ids are stable):
  pinned-uses, top-permissions, no-prt-checkout, no-inline-secrets, image-digest,
  image-push-isolation (only the two signing workflows push, sign or attest: reusable-build.yml
  the images, reusable-chart-release.yml the release chart; only docs-site.yml's deploy job, in
  the github-pages environment, holds pages: write), provenance
  (when a workflow calls reusable-build.yml, it must sign, verify and attest), osv-coverage,
  environment-for-secrets (a job that uses a secret, id-token or a cloud login declares an
  environment;
  a caller passes no secret, except release.yml's call of deploy.yml, which passes DEPLOY_SECRETS by
  name, each as `NAME: ${{ secrets.NAME }}`, and deploy.yml must declare them and scope each read to
  a job with an environment), timeouts, no-dry-run-env, documented-permissions, no-release-cache
  (the release path uses no build cache, no actions/cache and no setup-* cache).

The one remote reference known by name: a job's call of a workflow that lodestar-platform/pipelines
offers to callers (SHARED_WORKFLOWS), at a final tag vX.Y.Z or at a full commit with its version
comment. A call of its image or chart release (SHARED_RELEASES) is a signing caller: exactly
SHARED_GRANTS on the job, no secret, push only; what it signs, verifies, attests and caches is that
workflow's own business.

Known limitation: image-digest accepts a value that is one whole ``${{ }}`` expression (a digest
computed at run time, verified by the image-verify step); it cannot see through the expression.
"""

# ruff: noqa: ANN401  (parsed YAML is dynamically typed: LDict / LList / str)
from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

USAGE_ERROR = 2
REUSABLE_BUILD = ".github/workflows/reusable-build.yml"
SIGNING_JOB = "sign-attest"
# The per-platform SBOM attestation runs in its own matrix job, so it holds the same keyless grants.
ATTESTING_JOBS = (SIGNING_JOB, "attest-sbom")
# The release chart (v* tags) is signed in a workflow of its own, so a failed chart push never fails
# the images' path to the deploys: its one job holds the same keyless grants.
CHART_RELEASE = ".github/workflows/reusable-chart-release.yml"
# The workflows that may push, sign or attest, and the jobs in each that may attest.
SIGNING_WORKFLOWS = {REUSABLE_BUILD: ATTESTING_JOBS, CHART_RELEASE: ("chart",)}
# Publishing Scorecard results needs id-token: write (OIDC) and no cloud credential; the action's
# workflow restrictions allow no environment-free job but this one.
SCORECARD_WORKFLOW = ".github/workflows/scorecard.yml"
SCORECARD_JOB = "analysis"
# Publishing the docs site: actions/deploy-pages needs pages: write and id-token: write (an OIDC
# token that proves the run to GitHub Pages; no cloud credential, nothing is signed). Only this job
# may hold pages: write, and only in the github-pages environment (environment-for-secrets requires
# one for id-token).
PAGES_WORKFLOW = ".github/workflows/docs-site.yml"
PAGES_JOB = "deploy"
PAGES_ENVIRONMENT = "github-pages"
# The one caller allowed to pass secrets: release.yml's job that calls deploy.yml passes these
# environment secrets by name, each as `NAME: ${{ secrets.NAME }}` (a called workflow gets only the
# secrets its caller passes, and a job of deploy.yml that sets `environment:` then receives the
# environment's value). Never `secrets: inherit`; any other caller, callee, name or mapping is
# refused.
DEPLOY_CALLER = ".github/workflows/release.yml"
DEPLOY_CALLEE = ".github/workflows/deploy.yml"
DEPLOY_SECRETS = (
    "GCP_WIF_PROVIDER",
    "GCP_DEPLOYER_SA",
    "GCP_PROJECT_ID",
    "GKE_CLUSTER",
    "GKE_LOCATION",
    "EDGE_DOMAIN",
    "TRUSTED_PROXY_CIDRS",
    "KUBECONFIG_B64",
)
_BY_NAME = re.compile(r"^\$\{\{ secrets\.(\w+) \}\}$")
_REUSABLE_REF = "./" + REUSABLE_BUILD
_SIGNING_REFS = {"./" + w for w in SIGNING_WORKFLOWS}
_SIGNERS = " or ".join(w.rsplit("/", 1)[-1] for w in SIGNING_WORKFLOWS)  # for the messages
# The shared CI. These lists are the one place; check_workflows.py and scan_guard.py import them and
# nested-actions-check.sh holds a copy that a test compares.
SHARED_REPOSITORY = "lodestar-platform/pipelines"
SHARED_RELEASES = ("reusable-build-sign-attest.yml", "reusable-chart-release.yml")
SHARED_WORKFLOWS = (
    "reusable-ci.yml",
    *SHARED_RELEASES,
    "reusable-override-report.yml",
    "reusable-baseline.yml",
    "reusable-labels.yml",
)
# What docs/workflow-rules.md gives a call of a release, no more and no less.
SHARED_GRANTS = {
    "actions": "read",
    "contents": "read",
    "packages": "write",
    "id-token": "write",
    "attestations": "write",
}
_NUMBER = r"(?:0|[1-9][0-9]*)"
_FINAL_TAG = rf"v{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
_SHARED_REF = re.compile(
    rf"{re.escape(SHARED_REPOSITORY)}/\.github/workflows/"
    rf"(?P<name>{'|'.join(map(re.escape, SHARED_WORKFLOWS))})"
    rf"@(?:(?P<tag>{_FINAL_TAG})|[0-9a-f]{{40}})"
)


def _accepted(names: tuple[str, ...]) -> str:
    return f"{SHARED_REPOSITORY}/.github/workflows/{{{','.join(names)}}}@vX.Y.Z"


ACCEPTED_BY_TAG = _accepted(SHARED_WORKFLOWS)
ACCEPTED_RELEASES = _accepted(SHARED_RELEASES) + " (or a full commit with its '# vX.Y.Z' comment)"


def shared_tag_call(ref: object) -> bool:
    """A job's `uses:` that names a shared workflow by a final tag."""
    match = _SHARED_REF.fullmatch(ref) if isinstance(ref, str) else None
    return bool(match and match["tag"])


# The version comment of a shared workflow called by commit, as rest_of_line gives it.
SHARED_COMMENT = re.compile(rf"\s+#\s+{_FINAL_TAG}(\s.*)?$")


def rest_of_line(source: str, end: int, style: str | None) -> str:
    """What follows a scalar on the line of its value. A block scalar has no room for a comment
    there. The lint and check_workflows.py read a version comment from this alone."""
    return "" if style in ("|", ">") else source[end:].split("\n", 1)[0]


def _uses_comment(doc: Doc, holder: LDict) -> str:
    end = holder.value_ends.get("uses")
    return rest_of_line(doc.text, *end) if end else ""


_CLOUD_LOGIN_REF = (
    "./.github/workflows/deploy.yml"  # its caller grants id-token for the cloud login
)

_SHA_REF = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
_VERSION_COMMENT = re.compile(r"#\s*v\d+(\.\d+)*\S*\s*$")
_DOCKER_PIN = re.compile(r"^docker://\S+@sha256:[0-9a-f]{64}$")
_IMAGE_KEY = re.compile(r"(?i)(^|[_-])image$")
_IMAGE_PIN = re.compile(r"@sha256:[0-9a-f]{64}")
_WHOLE_EXPR = re.compile(r"^\$\{\{[^}]*\}\}$")
# GitHub's context and secret names are case-insensitive: `SECRETS.x` is `secrets.X`.
_SECRET_REF = re.compile(r"(?<![\w.-])secrets\b(?:\s*\.\s*(\w+))?", re.IGNORECASE)
_QUOTED = re.compile(r"'(?:[^']|'')*'")
_OSV_RUN = re.compile(r"osv-scanner|scan-osv\.sh")
_IMAGE_PUSH_RUN = re.compile(
    r"\bdocker\s+(?:buildx\s+)?(?:build|bake)\b(?:\\\n|[^\n])*--push\b"
    r"|\bdocker\s+(?:--[\w-]+(?:=|\s+)\S+\s+)*(?:image\s+)?push\b"
    r"|\bdocker(?:\s+compose|-compose)\b[^\n]*\bpush\b"
    r"|\bdocker\s+buildx\s+imagetools\s+create\b|\bskopeo\s+copy\b"
    r"|\bcosign\s+(?:sign|attest)\b"
    r"|\b(?:buildah|podman|oras)\s+push\b|\bcrane\s+(?:push|copy|cp)\b"
    r"|(?<![\w-])(?:--output|-o)(?:\s|\\\n|=|[\"'])+type=registry\b|\bpush=true\b"
)
_REGISTRY_OUTPUT = re.compile(r"type=registry|\bpush=true\b")
_PUSH_ACTION = re.compile(r"^(?:[\w.-]+/)?[\w.-]*(?:build-push-action|bake-action)@")
_COSIGN_SIGN = re.compile(r"\bcosign\s+sign\b")
_COSIGN_VERIFY = re.compile(r"\bcosign\s+verify\b")


class LDict(dict[str, Any]):
    """A mapping that remembers the line of each key (1-based)."""

    def __init__(self, line: int) -> None:
        super().__init__()
        self.line = line
        self.key_lines: dict[str, int] = {}
        # Of a scalar value: where it ends in the text, and its style.
        self.value_ends: dict[str, tuple[int, str | None]] = {}


class LList(list[Any]):
    """A sequence that remembers the line of each item (1-based)."""

    def __init__(self, line: int) -> None:
        super().__init__()
        self.line = line
        self.item_lines: list[int] = []


def _convert(node: yaml.Node) -> Any:
    """Turn a composed YAML node into LDict / LList / str (scalars stay strings)."""
    line = node.start_mark.line + 1
    if isinstance(node, yaml.MappingNode):
        mapping = LDict(line)
        for key_node, value_node in node.value:
            key = str(key_node.value)
            mapping[key] = _convert(value_node)
            mapping.key_lines[key] = key_node.start_mark.line + 1
            if isinstance(value_node, yaml.ScalarNode):
                mapping.value_ends[key] = (value_node.end_mark.index, value_node.style)
        return mapping
    if isinstance(node, yaml.SequenceNode):
        seq = LList(line)
        for item in node.value:
            seq.append(_convert(item))
            seq.item_lines.append(item.start_mark.line + 1)
        return seq
    return str(node.value)


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    check: str
    message: str

    def render(self) -> str:
        return f"{self.file}:{self.line}: {self.check} {self.message}"


@dataclass
class Doc:
    """One parsed workflow or composite action."""

    name: str
    text: str
    data: LDict
    lines: list[str] = field(default_factory=list)

    @property
    def is_workflow(self) -> bool:
        return "jobs" in self.data

    def jobs(self) -> Iterator[tuple[str, LDict]]:
        jobs = self.data.get("jobs")
        if isinstance(jobs, LDict):
            for job_id, job in jobs.items():
                if isinstance(job, LDict):
                    yield job_id, job

    def steps(self) -> Iterator[LDict]:
        """Every step of every job, or of a composite action."""
        groups: list[Any] = [j.get("steps") for _, j in self.jobs()]
        runs = self.data.get("runs")
        if isinstance(runs, LDict):
            groups.append(runs.get("steps"))
        for group in groups:
            if isinstance(group, LList):
                for step in group:
                    if isinstance(step, LDict):
                        yield step


def _scalars(node: Any) -> Iterator[str]:
    if isinstance(node, dict):
        for value in node.values():
            yield from _scalars(value)
    elif isinstance(node, list):
        for value in node:
            yield from _scalars(value)
    elif isinstance(node, str):
        yield node


def _expressions(text: str) -> Iterator[str]:
    """Yield the body of each ``${{ ... }}``, honouring quoted strings (a ``}}`` inside is text)."""
    pos = text.find("${{")
    while pos >= 0:
        end, quoted = pos + 3, False
        while end < len(text) and not (not quoted and text.startswith("}}", end)):
            quoted ^= text[end] == "'"
            end += 1
        yield text[pos + 3 : end]
        pos = text.find("${{", end)


def _secret_names(text: str) -> list[str]:
    """Names of `secrets` references inside expressions; `*` for bare `secrets` or `secrets[..]`."""
    return [
        m[1] or "*"
        for expr in _expressions(text)
        for m in _SECRET_REF.finditer(_QUOTED.sub("''", expr))
    ]


def _other_secrets(node: Any) -> bool:
    return any(n.upper() != "GITHUB_TOKEN" for t in _scalars(node) for n in _secret_names(t))


def _line(node: Any, key: str, default: int) -> int:
    return node.key_lines.get(key, default) if isinstance(node, LDict) else default


def _env_maps(doc: Doc) -> Iterator[LDict]:
    """Every `env:` mapping: workflow, job and step level."""
    candidates: list[Any] = [doc.data.get("env")]
    candidates += [j.get("env") for _, j in doc.jobs()]
    candidates += [s.get("env") for s in doc.steps()]
    for env in candidates:
        if isinstance(env, LDict):
            yield env


Check = Callable[[Doc], list[Finding]]


def _shared_release(doc: Doc, job: LDict) -> str | None:
    """The shared release that the job calls, by a final tag or a commented commit; else None."""
    ref = job.get("uses")
    match = _SHARED_REF.fullmatch(ref) if isinstance(ref, str) else None
    if not match or match["name"] not in SHARED_RELEASES:
        return None
    if not match["tag"] and not SHARED_COMMENT.match(_uses_comment(doc, job)):
        return None
    return match["name"]


def check_pinned_uses(doc: Doc) -> list[Finding]:
    found: list[Finding] = []
    jobs: list[LDict] = [j for _, j in doc.jobs()]
    for holder in jobs + list(doc.steps()):
        ref = holder.get("uses")
        if not isinstance(ref, str):
            continue
        line = holder.key_lines["uses"]
        ref = ref.strip()
        if ref.startswith("./"):
            continue  # local: the same commit
        if ref.startswith("docker://"):
            if not _DOCKER_PIN.match(ref):
                found.append(
                    Finding(
                        doc.name,
                        line,
                        "pinned-uses",
                        f"docker reference {ref} must carry @sha256:<64 hex>",
                    )
                )
            continue
        is_job = any(holder is j for j in jobs)
        if is_job and shared_tag_call(holder["uses"]):
            continue
        if not _SHA_REF.match(ref):
            msg = f"{ref} is not pinned to a 40-hex commit SHA"
            if ref.lower().startswith(SHARED_REPOSITORY + "/"):
                msg += f"; by tag, only a job may call {ACCEPTED_BY_TAG}"
            found.append(Finding(doc.name, line, "pinned-uses", msg))
            continue
        comment = _uses_comment(doc, holder)
        ours = is_job and ref.lower().startswith(SHARED_REPOSITORY + "/")
        if not (SHARED_COMMENT.match(comment) if ours else _VERSION_COMMENT.search(comment)):
            found.append(
                Finding(doc.name, line, "pinned-uses", f"{ref} has no '# vX.Y.Z' version comment")
            )
    return found


def check_top_permissions(doc: Doc) -> list[Finding]:
    if doc.is_workflow and "permissions" not in doc.data:
        return [
            Finding(
                doc.name,
                1,
                "top-permissions",
                "no top-level permissions (use `permissions: {}` or contents: read)",
            )
        ]
    return []


def check_no_prt_checkout(doc: Doc) -> list[Finding]:
    triggers = doc.data.get("on")
    names = list(triggers) if isinstance(triggers, (LDict, LList)) else [triggers]
    if "pull_request_target" not in names:
        return []
    checks_out = any(str(s.get("uses", "")).startswith("actions/checkout@") for s in doc.steps())
    line = _line(triggers, "pull_request_target", _line(doc.data, "on", 1))
    note = " and checks out code" if checks_out else ""
    return [
        Finding(
            doc.name,
            line,
            "no-prt-checkout",
            f"pull_request_target is banned in this repo (it is used here{note})",
        )
    ]


def check_no_inline_secrets(doc: Doc) -> list[Finding]:
    return [
        Finding(
            doc.name,
            step.key_lines["run"],
            "no-inline-secrets",
            "secrets inline in run: pass it through env:",
        )
        for step in doc.steps()
        if isinstance(step.get("run"), str) and _secret_names(step["run"])
    ]


def _image_findings(doc: Doc, value: Any, line: int, what: str) -> list[Finding]:
    if not isinstance(value, str) or not value.strip():
        return []
    value = value.strip()
    if _IMAGE_PIN.search(value) or _WHOLE_EXPR.match(value):
        return []  # pinned, or computed whole (a digest output checked at run time)
    return [
        Finding(
            doc.name,
            line,
            "image-digest",
            f"{what} image {value} is not pinned by @sha256:<64 hex>",
        )
    ]


def _job_image_findings(doc: Doc, job_id: str, job: LDict) -> list[Finding]:
    found: list[Finding] = []
    container = job.get("container")
    what = f"job {job_id} container"
    if isinstance(container, LDict):
        found += _image_findings(
            doc, container.get("image"), container.key_lines.get("image", 1), what
        )
    else:
        found += _image_findings(doc, container, _line(job, "container", 1), what)
    services = job.get("services")
    if isinstance(services, LDict):
        for name, svc in services.items():
            if isinstance(svc, LDict):
                found += _image_findings(
                    doc, svc.get("image"), svc.key_lines.get("image", 1), f"service {name}"
                )
    return found


def check_image_digest(doc: Doc) -> list[Finding]:
    found: list[Finding] = []
    for job_id, job in doc.jobs():
        found += _job_image_findings(doc, job_id, job)
    for env in _env_maps(doc):
        for key, value in env.items():
            if _IMAGE_KEY.search(key):
                found += _image_findings(doc, value, env.key_lines[key], f"env {key}")
    for step in doc.steps():
        with_ = step.get("with")
        if isinstance(with_, LDict):
            for key, value in with_.items():
                if _IMAGE_KEY.search(key):
                    found += _image_findings(doc, value, with_.key_lines[key], f"with {key}")
    return found


def _grants(perms: Any, scope: str) -> bool:
    return perms == "write-all" or (isinstance(perms, LDict) and perms.get(scope) == "write")


def _effective_permissions(doc: Doc, job: LDict) -> Any:
    return job["permissions"] if "permissions" in job else doc.data.get("permissions")


def _pushes_images(step: LDict) -> str | None:
    """Why this step is an image operation (push, sign or attest), or None."""
    ref = str(step.get("uses", ""))
    with_ = step.get("with")
    if _PUSH_ACTION.match(ref) and (
        not isinstance(with_, LDict)
        or str(with_.get("push", "false")).strip().lower() != "false"
        or _REGISTRY_OUTPUT.search(str(with_.get("outputs", "")))
    ):
        return f"{ref.split('@', maxsplit=1)[0]} with push"
    if ref.startswith("actions/attest"):
        return ref.split("@", maxsplit=1)[0]
    if _IMAGE_PUSH_RUN.search(str(step.get("run", ""))):
        return "a docker, cosign or registry push"
    return None


def _isolation(doc: Doc, line: int, message: str) -> Finding:
    return Finding(doc.name, line, "image-push-isolation", message)


def _triggers(doc: Doc) -> list[str]:
    on = doc.data.get("on")
    return [str(n) for n in on] if isinstance(on, (LDict, LList)) else [str(on)]


def _caller_isolation(doc: Doc, job_id: str, job: LDict, perms: Any) -> list[Finding]:
    """A job that calls a workflow: what it may grant to that callee."""
    callee = str(job.get("uses", "")).strip()
    found: list[Finding] = []
    pr = [n for n in _triggers(doc) if n.startswith("pull_request")]
    if callee in _SIGNING_REFS and pr:
        msg = f"job {job_id} calls {callee.rsplit('/', 1)[-1]} from a {pr[0]} workflow; push only"
        found.append(_isolation(doc, job.line, msg))
    ours = callee.lower().startswith(SHARED_REPOSITORY + "/")
    hint = f"; only {ACCEPTED_RELEASES} may" if ours else ""
    if callee not in _SIGNING_REFS:
        found += [
            _isolation(doc, job.line, f"job {job_id} grants {scope}: write to {callee}{hint}")
            for scope in ("packages", "attestations")
            if _grants(perms, scope)
        ]
    if callee not in {*_SIGNING_REFS, _CLOUD_LOGIN_REF} and _grants(perms, "id-token"):
        msg = f"job {job_id} grants id-token: write to {callee}; only signing and cloud login may"
        msg += f" (shared: {ACCEPTED_RELEASES})" if ours else ""
        found.append(_isolation(doc, job.line, msg))
    return found


def _release_call_isolation(doc: Doc, job_id: str, job: LDict, name: str) -> list[Finding]:
    """A call of a shared release: the docs' grants on the job itself, no secret, push only."""
    problems = [
        f"job {job_id} calls {name} from a {trigger} workflow; push only"
        for trigger in _triggers(doc)
        if trigger != "push"
    ]
    if job.get("permissions") != SHARED_GRANTS:
        grants = ", ".join(f"{scope}: {level}" for scope, level in SHARED_GRANTS.items())
        problems.append(f"job {job_id} calls {name}: the job must hold exactly {grants}")
    if "secrets" in job or any(_secret_names(t) for t in _scalars(job)):
        problems.append(f"job {job_id} passes a secret to {name}; pass none")
    return [_isolation(doc, job.line, message) for message in problems]


def _runner_isolation(doc: Doc, job_id: str, job: LDict, perms: Any) -> list[Finding]:
    """A job that runs steps, outside the signing workflows."""
    found = [
        _isolation(doc, job.line, f"job {job_id} holds {scope}: write; only {_SIGNERS} may")
        for scope in ("packages", "attestations")
        if _grants(perms, scope)
    ]
    for step in job.get("steps", []):
        what = _pushes_images(step) if isinstance(step, LDict) else None
        if what:
            msg = f"job {job_id} runs {what}; only {_SIGNERS} may push, sign or attest"
            found.append(_isolation(doc, job.line, msg))
    return found


def _pages_isolation(doc: Doc, job_id: str, job: LDict, perms: Any) -> list[Finding]:
    """Only the named docs-site deploy job publishes to Pages, in the github-pages environment."""
    if not _grants(perms, "pages"):
        return []
    if not (doc.name.endswith(PAGES_WORKFLOW) and job_id == PAGES_JOB and "uses" not in job):
        where = PAGES_WORKFLOW.rsplit("/", 1)[-1]
        return [
            _isolation(
                doc, job.line, f"job {job_id} holds pages: write; only {where} {PAGES_JOB} may"
            )
        ]
    env = job.get("environment")
    name = env.get("name") if isinstance(env, LDict) else env
    if name != PAGES_ENVIRONMENT:
        msg = f"job {job_id} holds pages: write outside the {PAGES_ENVIRONMENT} environment"
        return [_isolation(doc, job.line, msg)]
    return []


def check_image_push_isolation(doc: Doc) -> list[Finding]:
    """Only the signing workflows push, sign or attest; in each, only its named jobs attest."""
    if not doc.is_workflow:  # a composite action: its steps run inside whatever job calls it
        return [
            _isolation(doc, step.line, f"composite action runs {what}; only {_SIGNERS} may")
            for step in doc.steps()
            if (what := _pushes_images(step))
        ]
    found: list[Finding] = []
    for job_id, job in doc.jobs():
        if name := _shared_release(doc, job):
            found += _release_call_isolation(doc, job_id, job, name)
            continue
        perms = _effective_permissions(doc, job)
        signing = next(
            (jobs for w, jobs in SIGNING_WORKFLOWS.items() if doc.name.endswith(w)), None
        )
        # A signing job may hold write-all (it implies pages); an explicit pages: write never may.
        if signing is None or isinstance(perms, LDict):
            found += _pages_isolation(doc, job_id, job, perms)
        if signing is not None:
            if job_id not in signing and _grants(perms, "attestations"):
                who = " and ".join(signing)
                msg = f"job {job_id} holds attestations: write; only {who} may"
                found.append(_isolation(doc, job.line, msg))
        if "uses" in job:
            found += _caller_isolation(doc, job_id, job, perms)
        elif signing is None:
            found += _runner_isolation(doc, job_id, job, perms)
    return found


def _step_index(steps: list[Any], match: Callable[[LDict], bool]) -> int | None:
    return next((i for i, s in enumerate(steps) if isinstance(s, LDict) and match(s)), None)


ATTEST_GUARD = (
    "github.event.repository.visibility == 'public' || vars.ATTESTATIONS_ENABLED == 'true'"
)


def _guard_text(step: LDict) -> str:
    """The step's `if:` without `${{ }}` and with single spaces; empty when it has none."""
    expr = str(step.get("if", "")).strip()
    expr = re.sub(r"^\$\{\{(.*)\}\}$", r"\1", expr, flags=re.DOTALL)
    return " ".join(expr.split())


def _attest_pushes(step: LDict, action: str) -> bool:
    """The step attests with push-to-registry, guarded by exactly ATTEST_GUARD."""
    with_ = step.get("with")
    return (
        str(step.get("uses", "")).startswith(f"actions/{action}@")
        and isinstance(with_, LDict)
        and str(with_.get("push-to-registry", "")).strip().lower() == "true"
        and _guard_text(step) == ATTEST_GUARD
    )


def _attests_sbom(step: LDict) -> bool:
    """`actions/attest` with an `sbom-path`, or `actions/attest-sbom`, its deprecated wrapper."""
    if _attest_pushes(step, "attest-sbom"):
        return True
    return _attest_pushes(step, "attest") and bool(str(step["with"].get("sbom-path") or "").strip())


def _sbom_attested(doc: Doc) -> bool:
    """Some job of the file attests the SBOM with push-to-registry and the exact guard."""
    return any(
        _step_index(list(j.get("steps", [])), _attests_sbom) is not None for _, j in doc.jobs()
    )


_SHELL_COMMENT = re.compile(r"(?<![^\s;&|()])#.*")


def _proves(step: LDict, pattern: re.Pattern[str]) -> bool:
    """The step's `run:` matches, outside its shell comments: a comment signs and verifies nothing.
    A `#` inside a quoted text is taken for a comment too, which can only add a finding."""
    return bool(pattern.search(_SHELL_COMMENT.sub(" #", str(step.get("run", "")))))


def _signing_gaps(doc: Doc, job_id: str, job: LDict) -> list[Finding]:
    steps = list(job.get("steps", []))
    sign = _step_index(steps, lambda s: _proves(s, _COSIGN_SIGN))
    gaps: list[str] = []
    if sign is None:
        return [Finding(doc.name, job.line, "provenance", f"job {job_id} has no cosign sign step")]
    verify = _step_index(steps[sign + 1 :], lambda s: _proves(s, _COSIGN_VERIFY))
    if verify is None:
        gaps.append("a cosign verify step after the cosign sign step")
    gaps += [
        f"actions/{action} with push-to-registry: true and the guard `if: {ATTEST_GUARD}`"
        for action in ("attest-build-provenance",)
        if _step_index(steps, lambda s, a=action: _attest_pushes(s, a)) is None  # type: ignore[misc]
    ]
    if not _sbom_attested(doc):
        gaps.append(
            "actions/attest with sbom-path (or the deprecated actions/attest-sbom), "
            f"push-to-registry: true and the guard `if: {ATTEST_GUARD}`"
        )
    perms = job.get("permissions")
    gaps += [
        f"{scope}: write" for scope in ("id-token", "attestations") if not _grants(perms, scope)
    ]
    return [Finding(doc.name, job.line, "provenance", f"job {job_id} lacks {gap}") for gap in gaps]


def _job_pushes(job: LDict) -> bool:
    return any(_pushes_images(s) for s in job.get("steps", []) if isinstance(s, LDict))


def _could_publish(doc: Doc, job_id: str, job: LDict) -> bool:
    """The job holds a right to sign or publish, or pushes. id-token alone is not counted for a
    cloud login (an environment) and for Scorecard's documented job."""
    perms = _effective_permissions(doc, job)
    if _job_pushes(job) or any(_grants(perms, s) for s in ("packages", "attestations")):
        return True
    scorecard = doc.name.endswith(SCORECARD_WORKFLOW) and job_id == SCORECARD_JOB
    return _grants(perms, "id-token") and "environment" not in job and not scorecard


def _unsigned_chart(doc: Doc, job_id: str, job: LDict) -> list[Finding]:
    """An own chart release signs and verifies in the job that holds the rights or pushes."""
    steps = list(job.get("steps", []))
    sign = _step_index(steps, lambda s: _proves(s, _COSIGN_SIGN))
    if sign is not None and any(
        _proves(s, _COSIGN_VERIFY) for s in steps[sign + 1 :] if isinstance(s, LDict)
    ):
        return []
    msg = f"job {job_id} can publish beside a shared release: sign and verify in it (cosign)"
    return [Finding(doc.name, job.line, "provenance", msg)]


def check_provenance(docs: list[Doc]) -> list[Finding]:
    """When a workflow calls reusable-build.yml, that workflow must sign, verify and attest. Beside
    a call of a shared release, so must every own job that could publish (_could_publish)."""
    jobs = [(d, i, job) for d in docs for i, job in d.jobs()]
    called = any(str(job.get("uses", "")).strip() == _REUSABLE_REF for _, _, job in jobs)
    found: list[Finding] = []
    if any(_shared_release(d, job) for d, _, job in jobs):
        for doc, job_id, job in jobs:
            if "uses" in job or not _could_publish(doc, job_id, job):
                continue
            if doc.name.endswith(REUSABLE_BUILD):
                called = True
            elif doc.name.endswith(CHART_RELEASE):
                found += _unsigned_chart(doc, job_id, job)
            else:
                found += _signing_gaps(doc, job_id, job)
    if not called:
        return found
    build = next((d for d in docs if d.name.endswith(REUSABLE_BUILD)), None)
    if build is None:
        missing = f"{REUSABLE_BUILD} is called but missing"
        return [*found, Finding(REUSABLE_BUILD, 1, "provenance", missing)]
    signer = [
        (i, j)
        for i, j in build.jobs()
        if any(_proves(s, _COSIGN_SIGN) for s in j.get("steps", []) if isinstance(s, LDict))
    ]
    if not signer:
        msg = "no job in reusable-build.yml runs cosign sign"
        return [*found, Finding(build.name, 1, "provenance", msg)]
    return found + [f for i, j in signer for f in _signing_gaps(build, i, j)]


def _job_runs_osv(job: LDict) -> bool:
    steps = [s for s in job.get("steps", []) if isinstance(s, LDict)]
    if any(_OSV_RUN.search(str(s.get("run", ""))) for s in steps):
        return True
    if any("osv-scanner" in str(s.get("uses", "")) for s in steps):
        return True
    # A matrix leg that names the wrapper, run through the local wrapper directory.
    matrix = "\n".join(_scalars(job.get("strategy")))
    return "scan-osv.sh" in matrix and any(
        "infra/security/local/" in str(s.get("run", "")) for s in steps
    )


def check_osv_coverage(docs: list[Doc]) -> list[Finding]:
    for doc in docs:
        if not re.search(r"workflows/security\.ya?ml$", doc.name):
            continue
        if any(_job_runs_osv(job) for _, job in doc.jobs()):
            return []
        return [
            Finding(doc.name, 1, "osv-coverage", "security.yml has no job that runs osv-scanner")
        ]
    return [
        Finding(
            ".github/workflows/security.yml",
            1,
            "osv-coverage",
            "security.yml is missing, so there is no osv-scanner coverage",
        )
    ]


def _grants_id_token(perms: Any) -> bool:
    if isinstance(perms, LDict):
        return perms.get("id-token") == "write"
    return bool(perms == "write-all")


def _job_secret_reasons(job: LDict, *, top_idtoken: bool) -> list[str]:
    reasons: list[str] = []
    if _grants_id_token(job.get("permissions")) or (top_idtoken and "permissions" not in job):
        reasons.append("id-token: write")
    for step in job.get("steps", []):
        ref = str(step.get("uses", "")) if isinstance(step, LDict) else ""
        if ref.startswith("google-github-actions/auth@"):
            reasons.append("google-github-actions/auth")
        if ref.rstrip("/").endswith(".github/actions/cluster-access"):
            reasons.append("the cluster-access action")
    if _other_secrets(job):
        reasons.append("a secret other than GITHUB_TOKEN")
    return reasons


def _passes_deploy_secrets_by_name(doc: Doc, job: LDict) -> bool:
    """The exempt caller: release.yml's call of deploy.yml with `NAME: ${{ secrets.NAME }}` only."""
    secrets = job.get("secrets")
    if not (doc.name.endswith(DEPLOY_CALLER) and job.get("uses") == "./" + DEPLOY_CALLEE):
        return False
    if not isinstance(secrets, LDict) or not secrets:
        return False
    for name, value in secrets.items():
        match = _BY_NAME.match(value) if isinstance(value, str) else None
        if name not in DEPLOY_SECRETS or not match or match[1] != name:
            return False
    return not any(_other_secrets(v) for k, v in job.items() if k != "secrets")


def check_environment_for_secrets(doc: Doc) -> list[Finding]:
    found: list[Finding] = []
    env = doc.data.get("env")
    if _other_secrets(env):
        line = _line(doc.data, "env", 1)
        msg = "workflow-level env uses a secret, so no job can scope it to an environment"
        found.append(Finding(doc.name, line, "environment-for-secrets", msg))
    top_idtoken = _grants_id_token(doc.data.get("permissions"))
    for job_id, job in doc.jobs():
        if "uses" in job:  # a caller cannot declare environment:, so it must not pass secrets
            if _passes_deploy_secrets_by_name(doc, job):
                continue
            if job.get("secrets") == "inherit" or _other_secrets(job):
                msg = f"job {job_id} passes secrets to a called workflow (no environment)"
                found.append(Finding(doc.name, job.line, "environment-for-secrets", msg))
            continue
        if "environment" in job:
            continue
        reasons = _job_secret_reasons(job, top_idtoken=top_idtoken)
        # Keyless signing needs no cloud credential; only this one job is exempt.
        if any(doc.name.endswith(w) and job_id in j for w, j in SIGNING_WORKFLOWS.items()):
            reasons = [r for r in reasons if r != "id-token: write"]
        # Publishing Scorecard results (OIDC, no cloud credential): only this one job is exempt.
        if doc.name.endswith(SCORECARD_WORKFLOW) and job_id == SCORECARD_JOB:
            reasons = [r for r in reasons if r != "id-token: write"]
        if reasons:
            found.append(
                Finding(
                    doc.name,
                    job.line,
                    "environment-for-secrets",
                    f"job {job_id} uses {', '.join(dict.fromkeys(reasons))} with no environment:",
                )
            )
    return found


def _literal_environment(env: Any) -> bool:
    """A non-empty environment name that is not an expression (a string, or a mapping's `name`)."""
    name = env.get("name") if isinstance(env, LDict) else env
    return isinstance(name, str) and bool(name.strip()) and "${{" not in name


def check_deploy_secrets(docs: list[Doc]) -> list[Finding]:
    """The exempt caller's callee: deploy.yml exists, declares what is passed, scopes each read."""
    found: list[Finding] = []
    callee = next((d for d in docs if d.name.endswith(DEPLOY_CALLEE)), None)
    for doc in docs:
        for job_id, job in doc.jobs():
            if "uses" not in job or not _passes_deploy_secrets_by_name(doc, job):
                continue
            if callee is None:
                msg = f"job {job_id} passes secrets to {DEPLOY_CALLEE}, which is not in the scan"
                found.append(Finding(doc.name, job.line, "environment-for-secrets", msg))
                continue
            trigger = callee.data.get("on")
            call = trigger.get("workflow_call") if isinstance(trigger, LDict) else None
            declared = call.get("secrets") if isinstance(call, LDict) else None
            declared = declared if isinstance(declared, LDict) else {}
            missing = sorted(set(job["secrets"]) - set(declared))
            if missing:
                names = ", ".join(missing)
                msg = f"job {job_id} passes {names}, which {DEPLOY_CALLEE} does not declare"
                found.append(Finding(doc.name, job.line, "environment-for-secrets", msg))
            for callee_id, callee_job in callee.jobs():
                used = {n.upper() for t in _scalars(callee_job) for n in _secret_names(t)}
                if not used & set(DEPLOY_SECRETS):
                    continue
                if "environment" not in callee_job:
                    msg = f"job {callee_id} reads a deploy secret with no environment:"
                elif not _literal_environment(callee_job["environment"]):
                    msg = f"job {callee_id} needs a literal environment name for its deploy secrets"
                else:
                    continue
                found.append(Finding(callee.name, callee_job.line, "environment-for-secrets", msg))
    return found


# The release path is everything reachable from release.yml: the reusable workflows its jobs call
# and the local composite actions their steps use, transitively. It builds, signs, attests and
# deploys, so it must start cold: a cache that another job on main can write could inject a layer,
# a tool or a dependency that the signature and provenance then vouch for.
RELEASE_ROOT = ".github/workflows/release.yml"
NO_CACHE_REASON = (
    "the release path must use no cache (SLSA Build L3 isolation: one build must not be able to "
    "inject into a cache another build reads, and the output must not depend on one)"
)
_CACHE_WORDS = re.compile(r"--cache-(?:from|to)\b|\btype=(?:gha|registry|local|s3|azblob)\b")

# Fail closed: an action may appear on the release path only if it is listed here. Each entry is
# (inputs that must be the literal `false`, inputs that must be absent); an empty entry means the
# action has no cache. To add an action, read its action.yml at the pinned SHA, find every cache
# input and its default, and record both in the comment. Matching is case-insensitive (owner and
# repo names are). Not seen by this check: cache configuration read from a bake file, or from
# environment variables such as BUILDX_* or BUILDKIT_* set inside run: scripts or env: blocks.
_FREE: tuple[tuple[str, ...], tuple[str, ...]] = ((), ())
RELEASE_ACTIONS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    # No cache input at the pinned SHA (action.yml read):
    # actions/checkout 3d3c42e5aac5ba805825da76410c181273ba90b1
    "actions/checkout": _FREE,
    # actions/download-artifact 9000827ccba6bdab643e8b6fd33ac0654aef8333 (the artifact store)
    "actions/download-artifact": _FREE,
    # actions/upload-artifact cf430e030ddbb5b0abf93d22962f4752f3646cd9 (the artifact store)
    "actions/upload-artifact": _FREE,
    # docker/login-action 8aa5831fb8d48d8f76594c7ddde61ae58019f550
    "docker/login-action": _FREE,
    # actions/attest 59d89421af93a897026c735860bf21b6eb4f7b26
    "actions/attest": _FREE,
    # actions/attest-sbom c604332985a26aa8cf1bdc465b92731239ec6b9e
    "actions/attest-sbom": _FREE,
    # actions/attest-build-provenance 4d101475d8b20a2381f78447822ac1eab6504dd8
    "actions/attest-build-provenance": _FREE,
    # github/codeql-action/upload-sarif 33d7b85da1a04171e211befe2c739303b9a4c066
    "github/codeql-action/upload-sarif": _FREE,
    # google-github-actions/auth 7c6bc770dae815cd3e89ee6cdf493a5fab2cc093
    "google-github-actions/auth": _FREE,
    # google-github-actions/get-gke-credentials 3da1e46a907576cefaa90c484278bb5b259dd395
    "google-github-actions/get-gke-credentials": _FREE,
    # docker/setup-buildx-action f87e5991a6d7451dcb8d9637bfbc97413f497069: the input cache-binary
    # (default 'true') caches the buildx binary in the GitHub Actions cache, so it must be false.
    "docker/setup-buildx-action": (("cache-binary",), ()),
    # docker/build-push-action c3c9e263c25d99ce0380d002d59b67737d91b0dc: cache-from and cache-to
    # are the build cache inputs (no default); they must not be set.
    "docker/build-push-action": ((), ("cache-from", "cache-to")),
}


def _action_problem(ref: str, with_: Any) -> str | None:
    """Why an external action may not run on the release path, or None."""
    name = ref.split("@", maxsplit=1)[0].strip().lower()
    if name.startswith("actions/cache"):
        return f"{name} is a cache"
    if name not in RELEASE_ACTIONS:
        return (
            f"{name} is not in RELEASE_ACTIONS: check whether it caches (an input, or by default) "
            "and add it to the table in ci_hardening_lint.py"
        )
    must_be_false, must_be_absent = RELEASE_ACTIONS[name]
    # Action inputs are case-insensitive, so are the keys here.
    values = {str(k).lower(): v for k, v in (with_.items() if isinstance(with_, LDict) else [])}
    for key in must_be_false:
        if str(values.get(key, "")).strip().lower() != "false":
            return f"{name} caches by default: set `{key}: false`"
    for key in must_be_absent:
        if key in values:
            return f"{name} sets `{key}`"
    return None


_REMOTE_REF = re.compile(
    r"(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+)(?P<path>(?:/[^@\s/][^@\s]*)?)@(?P<rev>\S+)"
)
_LOCAL_WORKFLOW = re.compile(r"\.github/workflows/[^/]+\.ya?ml")

# The forms a `uses:` can take, and what the release path does with each:
#   remote-action          owner/repo@ref            must be in RELEASE_ACTIONS
#   remote-subdir-action   owner/repo/path@ref       must be in RELEASE_ACTIONS (owner/repo/path)
#   remote-workflow        owner/repo/.github/workflows/x.yml@ref
#                          refused: its caching cannot be seen
#   local-workflow         ./.github/workflows/x.yml, at job level
#                          followed
#   local-action           ./.github/actions/<name>  followed, only if it is a composite
#   docker                 docker://image            refused: its caching cannot be seen
#   refused                everything else, with the reason: a local action outside
#                          .github/actions/ (including ./), a missing, runs-less or non-composite
#                          action file, a workflow used as a step, an action used as a job, an
#                          unparsable reference.
# Nothing is accepted by default: a reference is allowed only by matching a form above.


def _local_action_docs(path: str, prefix: str, by_name: dict[str, Doc]) -> list[Doc]:
    names = (f"{prefix}{path}/action.yml", f"{prefix}{path}/action.yaml")
    return [by_name[n] for n in names if n in by_name]


def _classify_local(  # noqa: PLR0911
    ref: str, *, job: bool, prefix: str, by_name: dict[str, Doc]
) -> tuple[str, str | None]:
    path = ref.removeprefix("./").strip("/") if ref != "." else ""
    if ".." in path.split("/"):
        return "refused", f"{ref} climbs out of the repository"
    if _LOCAL_WORKFLOW.fullmatch(path):
        if not job:
            return "refused", f"{ref} is a workflow used as a step"
        # A missing file is no finding here: GitHub rejects the run before any job starts.
        return "local-workflow", None
    if job:
        return "refused", f"{ref} is not a reusable workflow under .github/workflows/"
    if not path.startswith(".github/actions/"):
        return (
            "refused",
            f"{ref} is a local action outside .github/actions/, which the lint does not read",
        )
    found = _local_action_docs(path, prefix, by_name)
    if not found:
        return "refused", f"{ref} has no action.yml to read"
    runs = found[0].data.get("runs")
    if not isinstance(runs, LDict):
        return "refused", f"{ref} has no runs: block, so its steps cannot be checked"
    if str(runs.get("using", "")).strip().lower() != "composite":
        return (
            "refused",
            f"{ref} is a {runs.get('using')} action; only composite actions can be checked",
        )
    return "local-action", None


def classify_uses(  # noqa: PLR0911
    ref: str, with_: Any, *, job: bool, prefix: str, by_name: dict[str, Doc]
) -> tuple[str, str | None]:
    """The form of a `uses:` on the release path, and why it is refused (None if allowed)."""
    ref = ref.strip()
    if not ref:
        return "refused", "an empty uses: reference"
    if ref.startswith("docker://"):
        return (
            "docker",
            f"{ref.split('@', maxsplit=1)[0]} is a container; the lint cannot see its caching",
        )
    if ref == "." or ref.startswith("./"):
        return _classify_local(ref, job=job, prefix=prefix, by_name=by_name)
    match = _REMOTE_REF.fullmatch(ref)
    if not match or ".." in match["path"].split("/"):
        return "refused", f"{ref!r} is not a reference the lint understands"
    path = match["path"].strip("/")
    if path.startswith(".github/workflows/"):
        return (
            "remote-workflow",
            f"{ref} is a remote workflow; the lint cannot verify its caching (known to use none: "
            f"{ACCEPTED_RELEASES})",
        )
    if job:
        return "refused", f"{ref} is an action used as a job"
    form = "remote-subdir-action" if path else "remote-action"
    return form, _action_problem(ref, with_)


def _release_docs(docs: list[Doc]) -> list[Doc]:
    """The docs reachable from release.yml through called workflows and composite actions."""
    by_name = {d.name: d for d in docs}
    root = next((d for d in docs if d.name.endswith(RELEASE_ROOT)), None)
    if root is None:
        return []
    prefix = root.name[: -len(RELEASE_ROOT)]
    reached: dict[str, Doc] = {}
    todo = [root]
    while todo:
        doc = todo.pop()
        if doc.name in reached:
            continue
        reached[doc.name] = doc
        for ref, job in [(str(j.get("uses", "")), True) for _, j in doc.jobs()] + [
            (str(st.get("uses", "")), False) for st in doc.steps()
        ]:
            form, problem = classify_uses(ref, None, job=job, prefix=prefix, by_name=by_name)
            if problem is None and form in ("local-workflow", "local-action"):
                path = ref.strip().removeprefix("./").strip("/")
                todo += (
                    [d for n, d in by_name.items() if n == prefix + path]
                    if form == "local-workflow"
                    else _local_action_docs(path, prefix, by_name)
                )
    return list(reached.values())


def _scan_texts(step: LDict) -> bool:
    """Backstop for every step, whatever the action: no cache text at all on the release path.
    This is deliberately blunt and fails closed. A legitimate future use of these words (for
    example `outputs: type=registry` for an export) needs a narrow, reviewed exemption here, not
    the removal of the scan."""
    with_ = step.get("with")
    texts = [str(step.get("run", ""))]
    if isinstance(with_, LDict):
        texts += list(_scalars(with_))
    return any(_CACHE_WORDS.search(t) for t in texts)


def check_no_release_cache(docs: list[Doc]) -> list[Finding]:
    reached = _release_docs(docs)
    if not reached:
        return []
    root = next(d for d in reached if d.name.endswith(RELEASE_ROOT))
    prefix = root.name[: -len(RELEASE_ROOT)]
    by_name = {d.name: d for d in docs}
    found: list[Finding] = []

    def add(doc: Doc, line: int, what: str) -> None:
        found.append(Finding(doc.name, line, "no-release-cache", f"{what}: {NO_CACHE_REASON}"))

    for doc in reached:
        holders = [(j, True) for _, j in doc.jobs()] + [(st, False) for st in doc.steps()]
        for holder, is_job in holders:
            if "uses" in holder and not (is_job and _shared_release(doc, holder)):
                _, problem = classify_uses(
                    str(holder["uses"]),
                    holder.get("with"),
                    job=is_job,
                    prefix=prefix,
                    by_name=by_name,
                )
                if problem:
                    add(doc, holder.line, problem)
            if not is_job and _scan_texts(holder):
                add(doc, holder.line, "a build cache type or flag")
    return found


def check_timeouts(doc: Doc) -> list[Finding]:
    return [
        Finding(doc.name, job.line, "timeouts", f"job {job_id} has no timeout-minutes")
        for job_id, job in doc.jobs()
        if "uses" not in job and "timeout-minutes" not in job
    ]


def check_no_dry_run_env(doc: Doc) -> list[Finding]:
    return [
        Finding(
            doc.name,
            number,
            "no-dry-run-env",
            "DRY_RUN appears here; the scanners treat it as skip-everything",
        )
        for number, line in enumerate(doc.lines, start=1)
        if re.search(r"\bDRY_RUN\b", line)
    ]


def _documented(doc: Doc, line: int) -> bool:
    here = doc.lines[line - 1]
    above = doc.lines[line - 2].strip() if line > 1 else ""
    return "#" in here or above.startswith("#")


def check_documented_permissions(doc: Doc) -> list[Finding]:
    found: list[Finding] = []
    blocks: list[Any] = [doc.data]
    blocks += [j for _, j in doc.jobs()]
    for holder in blocks:
        perms = holder.get("permissions")
        if isinstance(perms, str):
            if perms.strip() not in ("", "{}"):
                line = holder.key_lines["permissions"]
                if not _documented(doc, line):
                    found.append(
                        Finding(
                            doc.name,
                            line,
                            "documented-permissions",
                            f"permissions: {perms} needs a comment saying why",
                        )
                    )
        elif isinstance(perms, LDict):
            for scope, level in perms.items():
                line = perms.key_lines[scope]
                if (scope, level) != ("contents", "read") and not _documented(doc, line):
                    found.append(
                        Finding(
                            doc.name,
                            line,
                            "documented-permissions",
                            f"{scope}: {level} needs a comment (same or previous line)",
                        )
                    )
    return found


PER_DOC_CHECKS: tuple[Check, ...] = (
    check_pinned_uses,
    check_top_permissions,
    check_no_prt_checkout,
    check_no_inline_secrets,
    check_image_digest,
    check_image_push_isolation,
    check_environment_for_secrets,
    check_timeouts,
    check_no_dry_run_env,
    check_documented_permissions,
)


def gather(root: Path, listed: list[Path] | None = None) -> tuple[list[Doc], list[str]]:
    """Parse the listed files, else every workflow and composite action; (docs, error lines)."""
    wf, ac = root / ".github" / "workflows", root / ".github" / "actions"
    paths = sorted(
        listed
        if listed is not None
        else [
            *wf.glob("*.yml"),
            *wf.glob("*.yaml"),
            *ac.glob("**/action.yml"),
            *ac.glob("**/action.yaml"),
        ]
    )
    docs: list[Doc] = []
    errors: list[str] = []
    for path in paths:
        name = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        try:
            node = yaml.compose(text)
        except yaml.YAMLError as err:
            mark = getattr(err, "problem_mark", None)
            line = mark.line + 1 if mark else 1
            problem = str(getattr(err, "problem", None) or "invalid YAML")
            errors.append(f"{name}:{line}: parse-error {problem}")
            continue
        data = _convert(node) if node is not None else LDict(1)
        if isinstance(data, LDict):
            docs.append(Doc(name, text, data, text.splitlines()))
        else:
            errors.append(f"{name}:1: parse-error the top level is not a mapping")
    return docs, errors


def lint(docs: list[Doc]) -> list[Finding]:
    findings: list[Finding] = []
    for doc in docs:
        for check in PER_DOC_CHECKS:
            findings += check(doc)
    findings += check_provenance(docs) + check_osv_coverage(docs) + check_no_release_cache(docs)
    findings += check_deploy_secrets(docs)
    return sorted(findings, key=lambda f: (f.file, f.line, f.check))


def _write_report(json_file: Path, report: str) -> bool:
    """Write the JSON report in one step (a temp file, then a rename); False if it can't be."""
    tmp_file = json_file.with_name(json_file.name + f".{os.getpid()}.tmp")
    try:
        tmp_file.write_text(report + "\n")
        tmp_file.replace(json_file)
    except OSError as exc:
        tmp_file.unlink(missing_ok=True)
        print(f"ci_hardening_lint: cannot write {json_file}: {exc}", file=sys.stderr)
        return False
    return True


def main(argv: list[str]) -> int:
    args = argv[1:]
    as_json = "--json" in args
    json_file: Path | None = None
    if "--json-file" in args:  # --json-file PATH: human report on stdout, JSON report to PATH
        i = args.index("--json-file")
        if i + 1 >= len(args):
            print("ci_hardening_lint: --json-file needs a path", file=sys.stderr)
            return USAGE_ERROR
        json_file = Path(args[i + 1])
        del args[i : i + 2]
    positional = [a for a in args if a != "--json"]
    root = Path(positional[0]) if positional else Path()
    if not root.is_dir():
        print(f"ci_hardening_lint: not a directory: {root}", file=sys.stderr)
        return USAGE_ERROR
    docs, errors = gather(root)
    if not docs and not errors:
        print("ci_hardening_lint: no workflows or actions found under .github/", file=sys.stderr)
        return USAGE_ERROR
    findings = lint(docs)
    report = json.dumps(
        {
            "scan": "ci-hardening",
            "findings": [f.__dict__ for f in findings],
            "errors": errors,
            "status": "error" if errors else "red" if findings else "green",
        },
        indent=2,
    )
    if json_file is not None and not _write_report(json_file, report):
        return USAGE_ERROR
    if as_json:
        print(report)
    else:
        for finding in findings:
            print(finding.render())
        for error in errors:
            print(error)
        bad_files = len({f.file for f in findings})
        print(
            f"ci-hardening: {len(findings)} finding(s) in {bad_files} of {len(docs)} file(s), "
            f"{len(errors)} parse error(s)"
        )
    if errors:
        return USAGE_ERROR
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
