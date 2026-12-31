"""reusable-build-sign-attest.yml: who may write, what signing waits for, what its steps decide.

`simulate` runs the workflow's jobs as GitHub would order and skip them, from the file's `needs`
and `if`.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import gate_planner  # noqa: E402
import image_release  # noqa: E402

ACTIONS = ROOT / ".github" / "actions"
NAME = "reusable-build-sign-attest.yml"
TEXT = (ROOT / ".github" / "workflows" / NAME).read_text()
WORKFLOW = yaml.safe_load(TEXT)
ON = WORKFLOW.pop(True)  # YAML 1.1 reads the key `on` as true
JOBS = WORKFLOW["jobs"]
CALL = "lodestar-platform/pipelines/.github/workflows/" + NAME
SHA = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
MAIN = "refs/heads/main"
TAG = "refs/tags/v1.2.3"
# job -> the gate whose mode switches it
SWITCHED = {
    "scan": "vulnerability",
    "image-checks": "container-hardening",
    "licences": "licences",
    "dast": "dast",
}
CHECKING = ("plan", "build", "index", "sbom", "tests", "evidence", *SWITCHED)
ON_MODES = dict.fromkeys(SWITCHED.values(), "required")


def needs_of(job: str) -> list[str]:
    needs = JOBS[job].get("needs", [])
    return [needs] if isinstance(needs, str) else needs


def ancestors(job: str) -> set[str]:
    return set(needs_of(job)).union(*(ancestors(n) for n in needs_of(job)), set())


def holds(expression: str, values: dict) -> bool:
    text = " ".join(expression.split())
    text = text.replace("!cancelled()", "True").replace("always()", "True")
    text = text.replace("format('refs/heads/{0}', github.event.repository.default_branch)", "MAIN")
    text = re.sub(r"startsWith\(github\.ref, ('[^']*')\)", r"REF.startswith(\1)", text)
    text = text.replace("github.ref", "REF").replace("&&", " and ").replace("||", " or ")
    names = re.findall(r"(?:needs|github|inputs)(?:\.[\w-]+)+", text)
    for name in sorted(set(names), key=len, reverse=True):
        text = re.sub(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])", repr(values[name]), text)
    return eval(text, {"MAIN": MAIN, "REF": values["ref"]})  # noqa: S307 (the file's own text)


def simulate(
    event="push", ref=MAIN, fail=(), cancel=(), modes=None, publish="true", candidate="false"
):
    modes = {**ON_MODES, **(modes or {})}
    results: dict[str, str] = {}
    while len(results) < len(JOBS):
        for job in JOBS:
            if job in results or not set(needs_of(job)) <= set(results):
                continue
            values = {"ref": ref, "github.event_name": event, "needs.plan.outputs.publish": publish}
            values["needs.plan.outputs.candidate"] = candidate
            values |= {f"needs.plan.outputs.{gate}": mode for gate, mode in modes.items()}
            values |= {f"needs.{n}.result": results[n] for n in needs_of(job)}
            expression = str(JOBS[job].get("if", "True"))
            runs = holds(expression, values)
            if "cancelled()" not in expression and "always()" not in expression:
                runs = runs and all(results[a] == "success" for a in ancestors(job))
            outcome = "skipped"
            if runs:
                outcome = "failure" if job in fail else "cancelled" if job in cancel else "success"
            results[job] = outcome
    return results


def writes(job: str) -> dict:
    return {k: v for k, v in JOBS[job]["permissions"].items() if v == "write"}


def test_a_healthy_release_runs_every_job():
    assert set(simulate(ref=TAG).values()) == {"success"}


@pytest.mark.parametrize(
    ("event", "ref"),
    [
        ("pull_request", "refs/pull/1/merge"),
        ("pull_request_target", MAIN),
        ("workflow_run", MAIN),
        ("workflow_dispatch", MAIN),
        ("push", "refs/heads/feature"),
        ("push", "refs/tags/nightly"),
    ],
)
def test_no_job_that_may_write_runs_for_another_event(event, ref):
    results = simulate(event, ref)
    assert [job for job in JOBS if writes(job) and results[job] != "skipped"] == []


def test_the_permissions_of_every_job_are_exactly_these():
    assert {job: body["permissions"] for job, body in JOBS.items()} == {
        "plan": {"contents": "read"},
        "build": {"contents": "read", "packages": "write"},
        "index": {"packages": "write"},
        "sbom": {"packages": "read"},
        "scan": {"contents": "read"},
        "image-checks": {"contents": "read", "packages": "read"},
        "licences": {"contents": "read"},
        "dast": {"contents": "read", "packages": "read"},
        "tests": {"actions": "read"},
        "evidence": {},
        "sign": {"packages": "write", "id-token": "write", "attestations": "write"},
        "verify": {"packages": "read"},
        "publish": {"contents": "read", "packages": "write"},
        "report": {},
    }
    assert WORKFLOW["permissions"] == {}


def test_every_job_that_may_write_names_the_push_and_the_ref_itself():
    for job in (j for j in JOBS if writes(j)):
        condition = JOBS[job]["if"]
        assert "github.event_name == 'push' && (github.ref == " in condition, job
        assert "startsWith(github.ref, 'refs/tags/v'))" in condition, job


def all_steps() -> list[tuple[str, dict]]:
    """Every step of the workflow and of the actions that it uses, nested ones too."""
    found = [(job, step) for job, body in JOBS.items() for step in body["steps"]]
    for name in used_actions():
        steps = yaml.safe_load((ACTIONS / name / "action.yml").read_text())["runs"]["steps"]
        found += [(name, step) for step in steps]
    return found


def test_every_download_names_an_artifact_id_of_an_uploading_job():
    """Any job of a run can add or replace an artifact by name; an id is one upload."""
    downloads = [(n, s) for n, s in all_steps() if "download-artifact@" in s.get("uses", "")]
    assert downloads
    for name, step in downloads:
        given = step["with"]
        assert set(given) == {"artifact-ids", "merge-multiple", "path"}, (name, given)
        found = re.fullmatch(
            r"\$\{\{ (inputs\.sbom|steps\.[\w-]+\.outputs\.ids) \}\}", given["artifact-ids"]
        )
        assert found, (name, given)
        # download-artifact takes an empty id list for "everything"
        assert step["if"] == f"{found[1]} != ''", (name, step["if"])
    assert "pattern:" not in TEXT


def test_no_digest_travels_by_artifact():
    uploads = [s for _, s in all_steps() if "upload-artifact@" in s.get("uses", "")]
    assert not [s for s in uploads if re.search("release-(platform|index)", s["with"]["name"])]


@pytest.mark.parametrize(
    ("job", "name", "count"),
    [
        ("build", "digest", 12),
        ("index", "digest", 6),
        ("sbom", "sbom", 12),
        ("scan", "report", 12),
        ("licences", "report", 6),
        ("evidence", "evidence", 6),
    ],
)
def test_each_leg_of_a_matrix_writes_its_own_output_only(job, name, count):
    outputs = {k: v for k, v in JOBS[job]["outputs"].items() if k != "failed"}
    assert set(outputs) == {f"{name}-{slot}" for slot in range(count)}
    for slot in range(count):
        assert outputs[f"{name}-{slot}"].startswith(f"${{{{ matrix.slot == {slot} && ")
    assert count == (image_release.PLATFORM_SLOTS if count > 6 else image_release.IMAGE_SLOTS)


def test_the_jobs_without_a_matrix_hand_on_their_artifact_id():
    assert JOBS["tests"]["outputs"]["summary"] == "${{ steps.summary.outputs.artifact-id }}"
    assert JOBS["dast"]["outputs"]["report"] == "${{ steps.check.outputs.artifact-id }}"


def test_one_run_at_a_time_tags_an_image():
    assert JOBS["publish"]["concurrency"] == {
        "group": "release-tags-${{ matrix.repository }}",
        "cancel-in-progress": False,
    }


def test_the_only_secret_is_the_job_s_own_token():
    text = TEXT + "".join(p.read_text() for p in ACTIONS.glob("*/action.yml"))
    assert "secrets." not in TEXT
    assert "secrets" not in ON["workflow_call"]
    for name in used_actions():
        assert "secrets." not in (ACTIONS / name / "action.yml").read_text()
    assert "secrets: inherit" not in text


def test_no_input_chooses_a_matrix_a_mode_a_profile_or_a_tag():
    names = set(ON["workflow_call"]["inputs"])
    assert not {n for n in names if re.search(r"matrix|mode|profile|tag|required|digest", n)}
    assert ON["workflow_call"]["inputs"]["arm64"] == {
        "description": "Also build linux/arm64, on its native runner.",
        "type": "boolean",
        "default": False,
    }


def test_sign_needs_every_checking_job():
    assert set(needs_of("sign")) == set(CHECKING)


@pytest.mark.parametrize("job", CHECKING)
@pytest.mark.parametrize("how", ["fail", "cancel"])
def test_nothing_is_signed_after_a_job_that_failed_or_was_cancelled(job, how):
    results = simulate(ref=TAG, **{how: (job,)})
    assert results["sign"] == "skipped"
    assert results["verify"] == results["publish"] == "skipped"


@pytest.mark.parametrize(("job", "gate"), SWITCHED.items())
def test_a_gate_that_is_off_does_not_hold_the_release_back(job, gate):
    results = simulate(ref=TAG, modes={gate: "off"})
    assert results[job] == "skipped"
    assert results["sign"] == results["verify"] == results["publish"] == "success"


@pytest.mark.parametrize(("job", "gate"), SWITCHED.items())
@pytest.mark.parametrize("after", ["evidence", "sign"])
def test_a_job_skipped_without_the_plan_s_reason_stops_signing(job, gate, after):
    values = {"ref": TAG, "github.event_name": "push"}
    values |= {f"needs.plan.outputs.{g}": "required" for g in SWITCHED.values()}
    values |= {f"needs.{n}.result": "success" for n in needs_of(after)}
    assert holds(JOBS[after]["if"], values)
    values[f"needs.{job}.result"] = "skipped"
    assert not holds(JOBS[after]["if"], values)


@pytest.mark.parametrize("job", ["build", "index", "sbom", "tests"])
def test_a_job_that_always_has_to_run_may_never_be_skipped(job):
    values = {"ref": TAG, "github.event_name": "push"}
    values |= {f"needs.plan.outputs.{g}": "off" for g in SWITCHED.values()}
    values |= {f"needs.{n}.result": "success" for n in needs_of("sign")}
    values[f"needs.{job}.result"] = "skipped"
    assert not holds(JOBS["sign"]["if"], values)


def test_the_sbom_is_made_whatever_the_gate_says():
    assert "if" not in JOBS["sbom"]


def test_a_candidate_is_signed_and_verified_and_gets_no_release_tag():
    results = simulate(publish="false", candidate="true")
    assert results.pop("publish") == "skipped"
    assert set(results.values()) == {"success"}


@pytest.mark.parametrize(
    ("verify", "publish", "candidate", "listed"),
    [
        ("success", "success", "false", True),
        ("success", "skipped", "true", True),
        ("success", "skipped", "false", False),
        ("success", "failure", "false", False),
        ("success", "failure", "true", False),
        ("failure", "skipped", "true", False),
    ],
)
def test_the_images_are_listed_only_when_verified_and_tagged(verify, publish, candidate, listed):
    step = next(s for s in JOBS["report"]["steps"] if s.get("id") == "images")
    values = {
        "ref": MAIN,
        "needs.verify.result": verify,
        "needs.publish.result": publish,
        "needs.plan.outputs.candidate": candidate,
    }
    assert holds(step["if"], values) is listed


def test_tags_are_set_only_after_verify():
    for ref, publish in ((MAIN, "false"), (TAG, "true")):
        assert simulate(ref=ref, publish=publish)["publish"] == "success"
    assert simulate(ref=TAG, fail=("verify",))["publish"] == "skipped"
    assert "verify" in needs_of("publish")
    moving = [
        name
        for name in used_actions()
        if re.search(
            r'release-image.sh" (latest|release)', (ACTIONS / name / "action.yml").read_text()
        )
    ]
    assert moving == ["publish-latest"]
    assert [j for j in JOBS if "publish-latest" in str(JOBS[j])] == ["publish"]
    assert step_of("publish-latest", "Move latest")["if"] == "inputs.final == 'true'"


def used_actions() -> list[str]:
    found = []
    for body in JOBS.values():
        for step in body["steps"]:
            if step.get("uses", "").startswith("$/"):
                found.append(step["uses"].rsplit("/", 1)[1])
    return found


def test_only_these_jobs_check_the_project_out():
    out = {j for j, body in JOBS.items() if "actions/checkout@" in str(body)}
    assert out == {"plan", "build", "scan", "image-checks", "licences", "dast"}


def test_every_action_runs_the_scripts_of_its_own_commit_and_takes_values_through_env():
    for name in used_actions():
        steps = yaml.safe_load((ACTIONS / name / "action.yml").read_text())["runs"]["steps"]
        for step in steps:
            run = step.get("run", "")
            assert "${{" not in run, (name, step["name"])
            if "$OWN" in run:
                assert step["env"]["OWN"] == "${{ github.action_path }}/../../..", name
            for path in re.findall(r'"\$OWN/((?:scripts|infra)/[\w./-]+)"', run):
                assert (ROOT / path).is_file() or path.startswith(".tools"), (name, path)


def test_signing_runs_no_script_of_the_project():
    steps = yaml.safe_load((ACTIONS / "sign-release-image/action.yml").read_text())["runs"]["steps"]
    text = "\n".join(step.get("run", "") for step in steps)
    assert not re.search(
        r"GITHUB_WORKSPACE|PROJECT_ROOT|make |pnpm |uv |docker (run\b|build\b)", text
    )
    assert [j for j in JOBS if "id-token" in JOBS[j]["permissions"]] == ["sign"]
    order = [s.get("name", "") for s in steps]
    assert order.index("Check the digests and documents") < order.index(
        "Sign the index digest (keyless)"
    )


def test_every_attestation_is_pushed_and_names_the_index_or_a_platform():
    steps = [s for s in JOBS["sign"]["steps"] if "attest" in s.get("uses", "")]
    assert len(steps) == 8
    for step in steps:
        given = step["with"]
        assert given["push-to-registry"] is True
        assert given["subject-name"] == "${{ matrix.repository }}"
        assert re.fullmatch(
            r"\$\{\{ steps\.checked\.outputs\.(amd64-|arm64-)?digest \}\}", given["subject-digest"]
        )
    types = [s["with"]["predicate-type"] for s in steps if "predicate-type" in s["with"]]
    documented = (ROOT / "docs/evidence.md").read_text()
    assert len(types) == 4
    assert all(f"`{t}`" in documented for t in types)


def test_the_report_names_the_gates_that_this_workflow_owns():
    (report,) = [s for s in JOBS["report"]["steps"] if s.get("id") == "report"]
    gates = json.loads(report["with"]["gates"])
    known = [g["id"] for g in yaml.safe_load((ROOT / "policy/gates.yaml").read_text())["gates"]]
    assert set(gates) <= set(known)
    assert set(needs_of("report")) == set(JOBS) - {"report"}
    listed = {job for jobs in gates.values() for job in jobs}
    assert listed == set(JOBS) - {"publish", "report"}
    assert JOBS["report"]["if"] == "always()"


def test_the_images_are_listed_only_when_all_were_verified():
    (step,) = [s for s in JOBS["report"]["steps"] if s.get("id") == "images"]
    assert step["if"].startswith("needs.verify.result == 'success'")
    assert ON["workflow_call"]["outputs"]["images"]["value"] == "${{ jobs.report.outputs.images }}"


def test_advisory_never_goes_by_continue_on_error():
    assert "continue-on-error" not in TEXT
    for job in SWITCHED:
        assert JOBS[job]["outputs"]["failed"] == "${{ steps.check.outputs.failed }}"


def test_the_example_caller_grants_what_the_jobs_ask_for():
    blocks = re.findall(r"```yaml\n(.*?)```", (ROOT / "docs/release-images.md").read_text(), re.S)
    (block,) = [b for b in blocks if NAME + "@v" in b and "chart-release" not in b]
    caller = yaml.safe_load(block)
    assert caller[True] == {"push": {"branches": ["main"], "tags": ["v*"]}}
    assert caller["concurrency"]["cancel-in-progress"] is False
    ((_, job),) = caller["jobs"].items()
    order = ["read", "write"]
    wanted: dict[str, str] = {}
    for body in JOBS.values():
        for scope, level in body["permissions"].items():
            wanted[scope] = max(level, wanted.get(scope, "read"), key=order.index)
    assert job["permissions"] == wanted


# ---------------------------------------------------------------- image_release.py


def release(command: str, tmp_path: Path, **env: str):
    out = tmp_path / "out"
    out.write_text("")
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts/image_release.py"), command],
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), **env},
        capture_output=True,
        text=True,
        check=False,
    )
    values = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
    return done, values


def trigger(tmp_path, **change):
    env = {
        "EVENT_NAME": "push",
        "REF": TAG,
        "DEFAULT_BRANCH": "main",
        "WORKFLOW_REF": f"{CALL}@refs/tags/v1.0.0",
        "VISIBILITY": "public",
        "REPOSITORY": "Acme/Shop",
    } | change
    return release("trigger", tmp_path, **env)


def test_a_release_at_a_final_tag(tmp_path):
    done, out = trigger(tmp_path)
    assert done.returncode == 0, done.stdout
    assert out == {
        "identity": f"https://github.com/{CALL}@refs/tags/v1.0.0",
        "candidate": "false",
        "publish": "true",
        "prefix": "ghcr.io/acme/shop/",
    }


@pytest.mark.parametrize(
    "ref", [MAIN, "refs/tags/v1.2.3-rc.1", "refs/tags/v1.2", "refs/tags/v01.2.3"]
)
def test_latest_is_not_for_main_or_a_pre_release(tmp_path, ref):
    done, out = trigger(tmp_path, REF=ref)
    assert done.returncode == 0 and out["publish"] == "false"


def test_a_call_by_commit_is_a_candidate_and_never_publishes(tmp_path):
    done, out = trigger(tmp_path, WORKFLOW_REF=f"{CALL}@{SHA}")
    assert done.returncode == 0 and (out["candidate"], out["publish"]) == ("true", "false")
    assert out["identity"] == f"https://github.com/{CALL}@{SHA}"


def test_the_identity_is_the_one_verify_image_expects():
    script = (ROOT / "scripts/verify-image.sh").read_text()
    assert f"WORKFLOW=https://github.com/{CALL}\n" in script


@pytest.mark.parametrize(
    "change",
    [
        {"EVENT_NAME": "pull_request"},
        {"EVENT_NAME": "pull_request_target"},
        {"EVENT_NAME": "workflow_run"},
        {"REF": "refs/heads/feature"},
        {"WORKFLOW_REF": f"{CALL}@refs/heads/main"},
        {"WORKFLOW_REF": f"{CALL}@refs/tags/v1.0.0-rc.1"},
        {"WORKFLOW_REF": f"{CALL}@v1.0.0"},
        {"WORKFLOW_REF": f"evil/pipelines/.github/workflows/{NAME}@refs/tags/v1.0.0"},
        {"VISIBILITY": "private"},
    ],
)
def test_everything_else_is_refused_before_anything_is_built(tmp_path, change):
    done, out = trigger(tmp_path, **change)
    assert done.returncode == 1 and done.stdout.startswith("::error::") and not out


def test_a_private_repository_with_attestations_may_release(tmp_path):
    done, _ = trigger(tmp_path, VISIBILITY="private", ATTESTATIONS_ENABLED="true")
    assert done.returncode == 0


BACKEND = "ghcr.io/acme/shop/backend"


def planned(tmp_path, modes=None, repository=BACKEND, image="backend", **change):
    gates = {g: {"mode": "required"} for g in ("signed-images", "sbom", *SWITCHED.values())}
    gates |= {g: {"mode": m} for g, m in (modes or {}).items()}
    plan = {
        "profile": "standard",
        "gates": gates,
        "settings": {"vulnerability": {"fail_level": "high"}},
    }
    entry = {"id": image, "repository": repository}
    platform = entry | {"platform": "linux/amd64", "slug": "linux-amd64", "runner": "ubuntu-24.04"}
    env = {
        "PLAN": json.dumps(plan),
        "IMAGES": json.dumps({"include": [entry]}),
        "PLATFORMS": json.dumps({"include": [platform]}),
        "PREFIX": "ghcr.io/acme/shop/",
    } | change
    return release("plan", tmp_path, **env)


def test_the_plan_gives_the_matrices_and_the_modes(tmp_path):
    done, out = planned(tmp_path, {"licences": "advisory", "dast": "off"})
    assert done.returncode == 0, done.stdout
    assert json.loads(out["images"]) == {
        "include": [{"id": "backend", "repository": BACKEND, "slot": 0}]
    }
    assert out["backend-slot"] == "0"
    assert (out["licences"], out["dast"], out["backend"]) == ("advisory", "off", BACKEND)
    assert (out["fail-level"], out["profile"]) == ("high", "standard")
    assert json.loads(out["modes"])["container-hardening"] == "required"


@pytest.mark.parametrize(
    "change",
    [
        {"repository": "ghcr.io/acme/other/backend"},
        {"repository": "ghcr.io/acme/shop"},
        {"repository": "ghcr.io/acme/shop/Backend"},
        {"repository": "ghcr.io/acme/shop/../x"},
        {"repository": "ghcr.io/acme/shop/a:b"},
        {"image": "Back end"},
        {"modes": {"signed-images": "off"}},
        {"modes": {"dast": "maybe"}},
        {"PLATFORMS": '{"include": []}'},
    ],
)
def test_a_matrix_or_a_plan_of_a_wrong_form_is_refused(tmp_path, change):
    done, out = planned(tmp_path, **change)
    assert done.returncode == 1 and not out


def document(kind: str, **change) -> str:
    base = {"result": "passed", "mode": "required", "profile": "standard", "commit": SHA}
    return json.dumps(base | change)


PLATFORM = {"amd64": OTHER, "arm64": "sha256:" + "c" * 64}


def child(arch: str, **change) -> dict:
    return {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": PLATFORM[arch],
        "platform": {"os": "linux", "architecture": arch},
    } | change


def write_index(tmp_path: Path, manifests: list) -> None:
    index = {"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": manifests}
    (tmp_path / "index.json").write_text(json.dumps(index))


def tree(tmp_path: Path, image="backend", arches=("amd64",)) -> Path:
    source = tmp_path / "in"
    (source / "sbom").mkdir(parents=True)
    write_index(tmp_path, [child(arch) for arch in arches])
    for arch in arches:
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:00000000-0000-4000-8000-{arches.index(arch):012d}",
            "metadata": {"component": {"version": PLATFORM[arch]}},
            "components": [
                {"type": "library", "name": "both", "version": "1"},
                {"type": "library", "name": arch, "version": "1"},
            ],
        }
        (source / "sbom" / f"{image}.linux-{arch}.image.sbom.cdx.json").write_text(json.dumps(sbom))
    for folder, kind in [
        ("evidence", "vulnerability-scan"),
        ("evidence", "licences"),
        ("evidence", "dast"),
        ("tests", "test-summary"),
    ]:
        (source / folder).mkdir(exist_ok=True)
        (source / folder / f"{kind}.json").write_text(document(kind))
    return source


def sign_inputs(tmp_path, image="backend", arches=("amd64",), modes=None, **change):
    platforms = [
        {"id": image, "platform": f"linux/{a}", "slot": slot} for slot, a in enumerate(arches)
    ]
    builds = {f"digest-{slot}": PLATFORM[a] for slot, a in enumerate(arches)}
    env = {
        "ID": image,
        "IMAGE_SLOT": "0",
        "REPOSITORY": f"ghcr.io/acme/shop/{image}",
        "PREFIX": "ghcr.io/acme/shop/",
        "COMMIT": SHA,
        "PROFILE": "standard",
        "CANDIDATE": "false",
        "MODES": json.dumps(ON_MODES | (modes or {})),
        "PLATFORMS": json.dumps({"include": platforms}),
        "BUILD_OUTPUTS": json.dumps(builds),
        "INDEX_OUTPUTS": json.dumps({"digest-0": DIGEST}),
        "INDEX_RAW": str(tmp_path / "index.json"),
        "IN_DIR": str(tmp_path / "in"),
        "OUT_DIR": str(tmp_path / "sign"),
    } | change
    return release("sign-inputs", tmp_path, **env)


def test_sign_takes_checked_digests_and_documents(tmp_path):
    tree(tmp_path)
    done, out = sign_inputs(tmp_path)
    assert done.returncode == 0, done.stdout
    assert (out["digest"], out["amd64-digest"]) == (DIGEST, OTHER)
    assert {"sbom", "amd64-sbom", "vulnerability-scan", "licences", "dast", "test-summary"} <= set(
        out
    )
    assert "arm64-digest" not in out


def test_the_sbom_of_two_platforms_names_each_component_once(tmp_path):
    tree(tmp_path, arches=("amd64", "arm64"))
    done, out = sign_inputs(tmp_path, arches=("amd64", "arm64"))
    assert done.returncode == 0, done.stdout
    merged = json.loads(Path(out["sbom"]).read_text())
    assert sorted(c["name"] for c in merged["components"]) == ["amd64", "arm64", "both"]
    assert merged["metadata"]["component"]["version"] == DIGEST
    # actions/attest takes a CycloneDX document only with these three. The serial is the index's.
    assert merged["bomFormat"] == "CycloneDX" and merged["specVersion"]
    serial = merged["serialNumber"]
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", serial)
    assert not serial.startswith("urn:uuid:00000000")
    _, out = sign_inputs(tmp_path, arches=("amd64", "arm64"))
    assert json.loads(Path(out["sbom"]).read_text())["serialNumber"] == serial


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("sbom/backend.linux-amd64.image.sbom.cdx.json", '{"bomFormat": "SPDX"}'),
        (
            "sbom/backend.linux-amd64.image.sbom.cdx.json",
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "metadata": {"component": {"version": PLATFORM["amd64"]}},
                }
            ),
        ),
        ("evidence/licences.json", "{"),
        ("evidence/licences.json", document("licences", result="failed")),
        ("evidence/licences.json", document("licences", commit="f" * 40)),
        ("evidence/licences.json", document("licences", profile="lite")),
        ("evidence/licences.json", document("licences", mode="advisory")),
        ("tests/test-summary.json", document("test-summary", candidate=True)),
        ("tests/test-summary.json", document("test-summary", result="failed")),
    ],
)
def test_nothing_unchecked_reaches_signing(tmp_path, path, content):
    source = tree(tmp_path)
    (source / path).write_text(content)
    done, out = sign_inputs(tmp_path)
    assert done.returncode == 1 and not out, done.stdout


@pytest.mark.parametrize("kind", ["vulnerability-scan", "licences", "dast", "test-summary"])
def test_a_required_statement_that_is_missing_stops_signing(tmp_path, kind):
    source = tree(tmp_path)
    next(source.glob(f"*/{kind}.json")).unlink()
    done, out = sign_inputs(tmp_path)
    assert done.returncode == 1 and not out


def test_an_advisory_statement_may_fail_or_be_missing(tmp_path):
    source = tree(tmp_path)
    (source / "evidence/licences.json").write_text(
        document("licences", mode="advisory", result="failed")
    )
    (source / "evidence/dast.json").unlink()
    done, out = sign_inputs(tmp_path, modes={"licences": "advisory", "dast": "advisory"})
    assert done.returncode == 0, done.stdout
    assert "licences" in out and "dast" not in out


def test_a_statement_of_a_check_that_is_off_or_not_the_image_s_is_refused(tmp_path):
    tree(tmp_path)
    done, _ = sign_inputs(tmp_path, modes={"licences": "off"})
    assert done.returncode == 1
    shutil.rmtree(tmp_path / "in")
    tree(tmp_path, image="waf")
    done, _ = sign_inputs(tmp_path, image="waf")
    assert done.returncode == 1  # dast belongs to the backend alone


BOTH = ("amd64", "arm64")
ATTESTATION = {
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "digest": "sha256:" + "d" * 64,
    "platform": {"os": "unknown", "architecture": "unknown"},
    "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
}


@pytest.mark.parametrize(
    "manifests",
    [
        [child("amd64"), child("arm64"), child("amd64", digest=DIGEST)],
        [child("amd64")],
        [child("amd64", digest=PLATFORM["arm64"]), child("arm64", digest=OTHER)],
        [child("amd64"), child("arm64"), ATTESTATION],
        [],
        [child("amd64"), child("amd64")],
        [child("amd64"), child("arm64", mediaType="application/vnd.oci.image.index.v1+json")],
        [child("amd64"), child("arm64", platform={"os": "linux", "architecture": "arm64", "x": 1})],
    ],
    ids=["extra", "missing", "swapped", "attestation", "empty", "twice", "nested", "field"],
)
def test_an_index_of_other_children_is_never_signed(tmp_path, manifests):
    tree(tmp_path, arches=BOTH)
    write_index(tmp_path, manifests)
    done, out = sign_inputs(tmp_path, arches=BOTH)
    assert done.returncode == 1 and not out, done.stdout


def test_an_arm64_child_may_name_its_variant(tmp_path):
    tree(tmp_path, arches=BOTH)
    arm = child("arm64", platform={"os": "linux", "architecture": "arm64", "variant": "v8"})
    write_index(tmp_path, [arm, child("amd64")])
    done, _ = sign_inputs(tmp_path, arches=BOTH)
    assert done.returncode == 0, done.stdout


@pytest.mark.parametrize(
    "change",
    [
        {"BUILD_OUTPUTS": "{}"},
        {"BUILD_OUTPUTS": '{"digest-0": ""}'},
        {"BUILD_OUTPUTS": '{"digest-0": "latest"}'},
        {"BUILD_OUTPUTS": json.dumps({"digest-1": OTHER})},
        {"BUILD_OUTPUTS": json.dumps({"digest-0": DIGEST})},
        {"INDEX_OUTPUTS": "{}"},
        {"IMAGE_SLOT": "6"},
    ],
)
def test_signing_takes_its_digests_from_the_outputs_of_its_own_slots(tmp_path, change):
    tree(tmp_path)
    done, out = sign_inputs(tmp_path, **change)
    assert done.returncode == 1 and not out, done.stdout


def slot(tmp_path, outputs, **env):
    base = {"NAME": "sbom", "SLOT": "1", "KIND": "artifact", "AS": "value"}
    return release("slot", tmp_path, OUTPUTS=json.dumps(outputs), **base | env)


def test_a_leg_takes_the_value_of_its_slot(tmp_path):
    done, out = slot(tmp_path, {"sbom-0": "11", "sbom-1": "22"})
    assert done.returncode == 0 and out == {"value": "22"}
    done, out = slot(tmp_path, {"summary": "7"}, SLOT="", NAME="summary")
    assert out == {"value": "7"}


@pytest.mark.parametrize(
    "value",
    [None, "", "0", "1,2", "12a", " 3"],
    ids=["no", "empty", "zero", "two", "text", "space"],
)
def test_an_empty_or_malformed_value_is_refused(tmp_path, value):
    done, out = slot(tmp_path, {} if value is None else {"sbom-1": value})
    assert done.returncode == 1 and not out


def test_an_optional_value_may_be_empty_but_never_malformed(tmp_path):
    done, out = slot(tmp_path, {}, OPTIONAL="true")
    assert done.returncode == 0 and out == {"value": ""}
    assert slot(tmp_path, {"sbom-1": "x"}, OPTIONAL="true")[0].returncode == 1


def test_the_values_of_an_image_are_those_of_its_own_platforms(tmp_path):
    platforms = [
        {"id": image, "platform": f"linux/{arch}", "slot": n}
        for n, (image, arch) in enumerate((i, a) for i in ("waf", "backend") for a in BOTH)
    ]
    env = {
        "PLATFORMS": json.dumps({"include": platforms}),
        "ID": "backend",
        "NAME": "sbom",
        "KIND": "artifact",
        "AS": "ids",
    }
    outputs = {f"sbom-{n}": str(100 + n) for n in range(4)}
    done, out = release("slots", tmp_path, OUTPUTS=json.dumps(outputs), **env)
    assert done.returncode == 0 and out == {"ids": "102,103"}
    del outputs["sbom-3"]
    assert release("slots", tmp_path, OUTPUTS=json.dumps(outputs), **env)[0].returncode == 1
    done, out = release("slots", tmp_path, OUTPUTS=json.dumps(outputs), OPTIONAL="true", **env)
    assert done.returncode == 0 and out == {"ids": ""}


@pytest.mark.parametrize(("images", "status"), [(6, 0), (7, 1)])
def test_the_plan_has_a_slot_for_every_image_or_refuses(tmp_path, images, status):
    entries = [{"id": f"i{n}", "repository": f"ghcr.io/acme/shop/i{n}"} for n in range(images)]
    platforms = [
        e | {"platform": "linux/amd64", "slug": "linux-amd64", "runner": "r"} for e in entries
    ]
    done, out = planned(
        tmp_path,
        IMAGES=json.dumps({"include": entries}),
        PLATFORMS=json.dumps({"include": platforms}),
    )
    assert done.returncode == status, done.stdout
    if status:
        assert "at most 6 images" in done.stdout and not out
    else:
        assert [e["slot"] for e in json.loads(out["platforms"])["include"]] == list(range(6))


def test_the_run_s_tag_keeps_its_run_and_fits_a_tag(tmp_path):
    env = {"RUN_ID": "123", "RUN_ATTEMPT": "2"}
    done, out = release("run-tag", tmp_path, TAG="1.0.0-main-abc1234", **env)
    assert out == {"tag": "1.0.0-main-abc1234-run123.2"}
    done, out = release("run-tag", tmp_path, TAG="v" * 128, **env)
    assert len(out["tag"]) == 128 and out["tag"].endswith("-run123.2")


TAGS = ["v1.1.9", "v1.9.0", "v1.10.0", "v2.0.0", "v3.0.0-rc.1", "v9.9", "nightly"]


@pytest.mark.parametrize(
    ("tag", "tags", "latest"),
    [
        ("v2.0.0", TAGS, "true"),
        ("v1.1.9", TAGS, "false"),
        ("v1.10.0", TAGS[:3], "true"),
        ("v1.9.0", TAGS[:3], "false"),
        ("v1.9.0", TAGS, "false"),
    ],
)
def test_latest_is_for_the_highest_final_tag_alone(tmp_path, tag, tags, latest):
    (tmp_path / "tags").write_text("\n".join(tags) + "\n")
    done, out = release(
        "highest", tmp_path, REF=f"refs/tags/{tag}", TAGS_FILE=str(tmp_path / "tags")
    )
    assert done.returncode == 0 and out == {"latest": latest}, done.stdout


@pytest.mark.parametrize("ref", ["refs/tags/v4.0.0", "refs/tags/v3.0.0-rc.1", MAIN])
def test_a_list_without_this_tag_says_nothing_about_latest(tmp_path, ref):
    (tmp_path / "tags").write_text("\n".join(TAGS))
    done, out = release("highest", tmp_path, REF=ref, TAGS_FILE=str(tmp_path / "tags"))
    assert done.returncode == 1 and not out


def test_the_images_are_listed_by_digest_and_only_all_of_them(tmp_path):
    images = {"include": [{"id": "backend", "repository": BACKEND, "slot": 0}]}
    env = {"INDEX_OUTPUTS": json.dumps({"digest-0": DIGEST})}
    done, out = release("images", tmp_path, IMAGES=json.dumps(images), **env)
    assert json.loads(out["images"]) == {"backend": f"{BACKEND}@{DIGEST}"}
    images["include"].append({"id": "waf", "repository": "ghcr.io/acme/shop/waf", "slot": 1})
    done, out = release("images", tmp_path, IMAGES=json.dumps(images), **env)
    assert done.returncode == 1 and not out


def test_the_build_arguments_hold_the_commit_and_the_entry_s_own(tmp_path):
    done, _ = release(
        "build-args",
        tmp_path,
        ENTRY='{"build_args": {"A": "1"}}',
        SOURCE_URL="https://github.com/acme/shop",
        OWNER="acme",
        REF_NAME="main",
        SHA=SHA,
        CREATED="2026-01-01T00:00:00Z",
    )
    assert done.returncode == 0, done.stdout
    lines = (tmp_path / "out").read_text().splitlines()
    assert lines[0] == "build-args<<BUILD_ARGS_END" and lines[-1] == "BUILD_ARGS_END"
    assert {"A=1", f"VCS_REF={SHA}", "BUILD_DATE=2026-01-01T00:00:00Z"} <= set(lines)


def evidence(tmp_path, modes, image="backend"):
    (tmp_path / "in").mkdir(exist_ok=True)
    return release(
        "evidence",
        tmp_path,
        ID=image,
        COMMIT=SHA,
        PROFILE="standard",
        MODES=json.dumps(modes),
        FAIL_LEVEL="high",
        IN_DIR=str(tmp_path / "in"),
        OUT_DIR=str(tmp_path / "evidence"),
    )[0]


def grype_report(tmp_path, severity):
    folder = tmp_path / "in" / "vulnerability-scan"
    folder.mkdir(parents=True)
    report = {
        "descriptor": {"name": "grype", "db": {"status": {"built": "2026-01-01T00:00:00Z"}}},
        "matches": [{"vulnerability": {"severity": severity}}],
    }
    (folder / "linux-amd64.json").write_text(json.dumps(report))


OFF = {"vulnerability": "required", "licences": "off", "dast": "off"}


@pytest.mark.parametrize(("severity", "status"), [("Low", 0), ("Critical", 1)])
def test_a_required_check_that_failed_stops_at_the_evidence(tmp_path, severity, status):
    grype_report(tmp_path, severity)
    done = evidence(tmp_path, OFF)
    assert done.returncode == status, done.stderr
    assert (tmp_path / "evidence/vulnerability-scan.json").exists() == (status == 0)


def test_an_advisory_check_that_failed_says_so_in_its_document(tmp_path):
    grype_report(tmp_path, "Critical")
    done = evidence(tmp_path, OFF | {"vulnerability": "advisory"})
    assert done.returncode == 0, done.stderr
    written = json.loads((tmp_path / "evidence/vulnerability-scan.json").read_text())
    assert (written["result"], written["mode"]) == ("failed", "advisory")
    assert written["tool"]["version"].startswith("v")


@pytest.mark.parametrize(("mode", "status"), [("required", 1), ("advisory", 0)])
def test_a_check_without_a_report_blocks_only_when_required(tmp_path, mode, status):
    done = evidence(tmp_path, OFF | {"vulnerability": "off", "licences": mode})
    assert done.returncode == status
    assert not (tmp_path / "evidence/licences.json").exists()


def test_dast_is_written_for_the_backend_only(tmp_path):
    modes = OFF | {"vulnerability": "off", "dast": "required"}
    assert evidence(tmp_path, modes, image="waf").returncode == 0
    assert evidence(tmp_path, modes).returncode == 1


# ---------------------------------------------------------------- the actions' own steps


def step_of(action: str, title: str) -> dict:
    steps = yaml.safe_load((ACTIONS / action / "action.yml").read_text())["runs"]["steps"]
    (step,) = [s for s in steps if s.get("name") == title]
    return step


def run_step(tmp_path, action: str, title: str, stubs: dict, **env: str):
    own = tmp_path / "own"
    shutil.copytree(ROOT / "scripts", own / "scripts", dirs_exist_ok=True)
    (own / "infra/security").mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / "infra/security/grant.yaml", own / "infra/security")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in stubs.items():
        path = own / "infra/security/run.sh" if name == "run.sh" else bin_dir / name
        path.write_text(f'#!/usr/bin/env bash\necho "{name} $*" >>"$STUB_LOG"\n{body}\n')
        path.chmod(0o755)
    (tmp_path / "work").mkdir(exist_ok=True)
    out = tmp_path / "output"
    out.write_text("")
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step_of(action, title)["run"]],
        cwd=tmp_path / "work",
        env={
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "OWN": str(own),
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_WORKSPACE": str(tmp_path / "work"),
            "GITHUB_OUTPUT": str(out),
            "STUB_LOG": str(tmp_path / "log"),
            **env,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    log = (tmp_path / "log").read_text() if (tmp_path / "log").exists() else ""
    return done, out.read_text(), log


@pytest.mark.parametrize(("mode", "status"), [("required", 1), ("advisory", 0)])
def test_the_scan_keeps_its_json_and_blocks_by_the_mode(tmp_path, mode, status):
    name = "backend.linux-amd64.image.vuln.grype.json"
    scan = f'mkdir -p "${{@: -1}}/grype"; echo "{{}}" >"${{@: -1}}/grype/{name}"'
    done, output, log = run_step(
        tmp_path,
        "scan-release-image",
        "Scan the SBOM",
        {"run.sh": scan + "\nexit 1"},
        ID="backend",
        SLUG="linux-amd64",
        FAIL_LEVEL="critical",
        MODE=mode,
    )
    assert done.returncode == status, done.stderr
    assert output == "failed=true\n"
    assert (tmp_path / "vulnerability/linux-amd64.json").read_text() == "{}\n"
    assert "scan-vulnerabilities.sh -q -l critical" in log


@pytest.mark.parametrize(("mode", "status"), [("required", 1), ("advisory", 0)])
def test_the_licences_keep_grant_s_json_and_block_by_the_mode(tmp_path, mode, status):
    (tmp_path / "sboms").mkdir()
    (tmp_path / "sboms/backend.linux-amd64.image.sbom.cdx.json").write_text("{}")
    done, output, log = run_step(
        tmp_path,
        "check-image-licences",
        "Check the licences",
        {"grant": 'echo "{\\"tool\\": \\"grant\\"}"; exit 1'},
        ID="backend",
        MODE=mode,
    )
    assert done.returncode == status, done.stderr
    assert json.loads((tmp_path / "licences/linux-amd64.json").read_text()) == {"tool": "grant"}
    assert output == "failed=true\n" and " -o json" in log


@pytest.mark.parametrize(
    ("modes", "image", "kinds"),
    [
        (ON_MODES, "backend", "vulnerability-scan,licences,dast,test-summary"),
        (ON_MODES, "waf", "vulnerability-scan,licences,test-summary"),
        (dict.fromkeys(ON_MODES, "advisory"), "backend", "test-summary"),
    ],
)
def test_verify_asks_for_the_required_statements(tmp_path, modes, image, kinds):
    verify = tmp_path / "own/scripts/verify-image.sh"
    shutil.copytree(ROOT / "scripts", tmp_path / "own/scripts")
    verify.write_text('#!/usr/bin/env bash\necho "$*" >"$STUB_LOG"\n')
    env = {
        "ID": image,
        "REPOSITORY": BACKEND,
        "PROFILE": "standard",
        "MODES": json.dumps(modes),
        "IDENTITY": "x",
        "CANDIDATE": "false",
        "PROJECT": "acme/shop",
        "SHA": SHA,
        "DIGEST": DIGEST,
    }
    done = subprocess.run(
        [
            "bash",
            "-eo",
            "pipefail",
            "-c",
            step_of("verify-release-image", "Verify the image")["run"],
        ],
        env={
            "PATH": os.environ["PATH"],
            "OWN": str(tmp_path / "own"),
            "RUNNER_TEMP": str(tmp_path),
            "STUB_LOG": str(tmp_path / "log"),
            **env,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    asked = (tmp_path / "log").read_text().split()
    assert asked[0] == f"{BACKEND}@{DIGEST}"
    assert asked[asked.index("--required") + 1] == kinds
    assert "--candidate" not in asked


@pytest.mark.parametrize(("mode", "status"), [("required", 1), ("advisory", 0)])
def test_a_dast_without_a_backend_image_says_so(tmp_path, mode, status):
    done, output, _ = run_step(
        tmp_path, "scan-release-dast", "ZAP baseline", {}, REPOSITORY="", MODE=mode
    )
    assert done.returncode == status
    assert "no image has the id backend" in done.stdout and output == "failed=true\n"


def test_every_gate_that_the_policy_gives_to_this_workflow_is_run_by_it():
    """`CI OK` does not judge these gates, so a gate that is not run here would never be."""
    rules = gate_planner.load_gates()
    given = {gate for gate, rule in rules.items() if rule["workflow"]}
    assert given == {"signed-images", "sbom", "vulnerability", "licences"}
    assert given <= set(image_release.GATES)
    assert (ROOT / f".github/workflows/{gate_planner.RELEASE_WORKFLOW}.yml").is_file()


# Reports the pinned version, and writes a small CycloneDX document to stdout.
SYFT = """#!/usr/bin/env bash
if [[ "$*" == *version* ]]; then echo "Version: {version}"; exit 0; fi
echo '{{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}}'
"""


def test_the_sbom_step_runs_as_on_a_runner(tmp_path):
    # The step makes a project of its own; run.sh refuses it on GitHub when it is no git checkout.
    steps = yaml.safe_load((ACTIONS / "make-image-sbom" / "action.yml").read_text())["runs"][
        "steps"
    ]
    (step,) = [s for s in steps if s.get("name") == "Make the SBOM"]
    (tmp_path / "scanner-bin").mkdir()
    syft = tmp_path / "scanner-bin" / "syft"
    pins = yaml.safe_load((ROOT / "infra/security/config.yaml").read_text())["tools"]
    syft.write_text(SYFT.format(version=pins["syft"]))
    syft.chmod(0o755)
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        env={
            **os.environ,
            "OWN": str(ROOT),
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_ACTIONS": "true",
            "ID": "backend",
            "SLUG": "linux-amd64",
            "REPOSITORY": "ghcr.io/o/r/backend",
            "DIGEST": "sha256:" + "a" * 64,
        },
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert (tmp_path / "sbom" / "backend.linux-amd64.image.sbom.cdx.json").stat().st_size > 0


GRANT = """#!/usr/bin/env bash
cat "${RUNNER_TEMP}/report.json"
exit 1
"""


def test_the_licence_step_names_what_it_refuses(tmp_path):
    loaded = yaml.safe_load((ACTIONS / "check-image-licences" / "action.yml").read_text())
    steps = loaded["runs"]["steps"]
    (step,) = [s for s in steps if s.get("name") == "Check the licences"]
    packages = [
        {"id": "npm:good@1", "decision": "allow", "licenses": [{"id": "MIT"}]},
        {"id": "npm:bad@2\n::error::made up", "decision": "deny", "licenses": [{"id": "AGPL-3.0"}]},
    ]
    report = {"run": {"targets": [{"evaluation": {"findings": {"packages": packages}}}]}}
    (tmp_path / "report.json").write_text(json.dumps(report))
    (tmp_path / "scanner-bin").mkdir()
    (tmp_path / "scanner-bin" / "grant").write_text(GRANT)
    (tmp_path / "scanner-bin" / "grant").chmod(0o755)
    (tmp_path / "sboms").mkdir()
    (tmp_path / "sboms" / "backend.linux-amd64.image.sbom.cdx.json").write_text("{}")
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        env={
            **os.environ,
            "OWN": str(ROOT),
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_WORKSPACE": str(tmp_path),
            "GITHUB_OUTPUT": str(tmp_path / "out"),
            "ID": "backend",
            "MODE": "required",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1, result.stderr
    assert "AGPL-3.0" in result.stdout and "good" not in result.stdout
    assert not [line for line in result.stdout.splitlines() if line.lstrip().startswith("::")]
