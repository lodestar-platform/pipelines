"""reusable-chart-release.yml: who may write, what a push and a signature wait for, its steps."""

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml
from test_image_workflow import MAIN, SHA, TAG, holds

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = ROOT / ".github" / "actions"
NAME = "reusable-chart-release.yml"
TEXT = (ROOT / ".github" / "workflows" / NAME).read_text()
WORKFLOW = yaml.safe_load(TEXT)
ON = WORKFLOW.pop(True)  # YAML 1.1 reads the key `on` as true
JOBS = WORKFLOW["jobs"]
CALL = "lodestar-platform/pipelines/.github/workflows/" + NAME
CHART = "ghcr.io/acme/shop/charts/app"
DIGEST = "sha256:" + "a" * 64
PACKED = "b" * 64
AFTER = ("tests", "package", "push", "sign", "verify")


def needs_of(job: str) -> list[str]:
    return JOBS[job].get("needs", [])


def simulate(event="push", ref=TAG, fail=(), cancel=(), release="true", folder="", accepted=""):
    results: dict[str, str] = {}
    for job in JOBS:  # the file lists each job after what it needs
        assert set(needs_of(job)) <= set(results)
        values = {"ref": ref, "github.event_name": event, "needs.plan.outputs.release": release}
        values |= {"inputs.charts-folder": folder, "needs.plan.outputs.release-ref": accepted}
        values |= {f"needs.{n}.result": results[n] for n in needs_of(job)}
        expression = str(JOBS[job].get("if", "True"))
        runs = holds(expression, values)
        if "always()" not in expression:
            runs = runs and all(results[n] == "success" for n in needs_of(job))
        outcome = "failure" if job in fail else "cancelled" if job in cancel else "success"
        results[job] = outcome if runs else "skipped"
    return results


def writes(job: str) -> bool:
    return "write" in JOBS[job]["permissions"].values()


def test_the_permissions_of_every_job_are_exactly_these():
    assert {job: body["permissions"] for job, body in JOBS.items()} == {
        "plan": {"contents": "read"},
        "tests": {"actions": "read"},
        "package": {"contents": "read"},
        "push": {"packages": "write"},
        "sign": {"packages": "write", "id-token": "write", "attestations": "write"},
        "verify": {"packages": "read"},
        "report": {},
    }
    assert WORKFLOW["permissions"] == {}


def test_a_release_at_a_tag_runs_every_job_in_this_order():
    assert list(JOBS) == ["plan", *AFTER, "report"]
    assert set(simulate().values()) == {"success"}


def test_a_push_without_a_chart_is_a_success_that_runs_nothing_more():
    results = simulate(ref=MAIN, release="false")
    assert results == {"plan": "success", **dict.fromkeys(AFTER, "skipped"), "report": "success"}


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
    for job in (j for j in JOBS if writes(j)):
        assert "github.event_name == 'push' && (github.ref == " in JOBS[job]["if"], job


@pytest.mark.parametrize("job", ["plan", "tests", "package", "push", "sign"])
@pytest.mark.parametrize("how", ["fail", "cancel"])
def test_nothing_goes_on_after_a_job_that_failed_or_was_cancelled(job, how):
    results = simulate(**{how: (job,)})
    later = list(JOBS)[list(JOBS).index(job) + 1 : -1]
    if job in ("tests", "package"):
        later = ["push", "sign", "verify"]
    assert {results[j] for j in later} == {"skipped"}


def test_push_and_sign_wait_for_the_tests_and_the_package():
    for job in ("push", "sign"):
        assert {"plan", "tests", "package"} <= set(needs_of(job))
    assert "push" in needs_of("sign") and "sign" in needs_of("verify")


@pytest.mark.parametrize("result", ["success", "failure", "skipped", "cancelled"])
def test_the_chart_is_named_only_when_it_verified(result):
    step = JOBS["report"]["steps"][0]
    values = {"ref": MAIN, "needs.verify.result": result}
    assert holds(step["if"], values) is (result == "success")
    for name, output in ON["workflow_call"]["outputs"].items():
        assert output["value"] == "${{ jobs.report.outputs." + name + " }}"
    assert set(ON["workflow_call"]["outputs"]) == {"chart", "version", "digest"}


def test_one_run_at_a_time_pushes_a_chart():
    assert JOBS["push"]["concurrency"] == {
        "group": "release-chart-${{ needs.plan.outputs.chart }}",
        "cancel-in-progress": False,
    }


def action_steps(name: str) -> list[dict]:
    return yaml.safe_load((ACTIONS / name / "action.yml").read_text())["runs"]["steps"]


def used_actions() -> list[str]:
    steps = [s for body in JOBS.values() for s in body["steps"]]
    return [s["uses"].rsplit("/", 1)[1] for s in steps if s.get("uses", "").startswith("$/")]


def test_downloads_are_by_the_id_of_an_upload():
    steps = [s for name in used_actions() for s in action_steps(name)]
    downloads = [s for s in steps if "download-artifact@" in s.get("uses", "")]
    assert len(downloads) == 2
    for step in downloads:
        assert set(step["with"]) == {"artifact-ids", "merge-multiple", "path"}
        assert step["with"]["artifact-ids"] == "${{ " + step["if"].removesuffix(" != ''") + " }}"


def test_the_tests_artifact_does_not_take_the_name_of_the_images():
    """One run releases both, and an upload of a name that exists fails."""
    (step,) = JOBS["tests"]["steps"]
    assert step["with"]["artifact-name"] != "release-tests"


def test_only_plan_and_package_check_the_project_out_and_no_secret_is_used():
    out = {j for j, body in JOBS.items() if "actions/checkout@" in str(body)}
    assert out == {"plan", "package"}
    assert "secrets." not in TEXT and "continue-on-error" not in TEXT
    for name in used_actions():
        assert "secrets." not in (ACTIONS / name / "action.yml").read_text()


def test_every_action_runs_its_own_scripts_and_takes_values_through_env():
    for name in used_actions():
        for step in action_steps(name):
            run = step.get("run", "")
            assert "${{" not in run, (name, step["name"])
            if "$OWN" in run:
                assert step["env"]["OWN"] == "${{ github.action_path }}/../../..", name
            for path in re.findall(r'"\$OWN/(scripts/[\w./-]+)"', run):
                assert (ROOT / path).is_file(), (name, path)


def test_the_order_of_the_push_and_of_the_signature():
    push = [s.get("name", s.get("uses", "")) for s in action_steps("push-chart")]
    order = [
        "Check the package against the plan",
        "The version names nothing yet",
        "Push the chart",
    ]
    assert [s for s in push if s in order] == order
    sign = [s.get("name", "") for s in action_steps("sign-release-chart")]
    assert sign.index("Check the chart and the test summary") < sign.index(
        "Sign the chart digest (keyless)"
    )
    steps = [s for s in JOBS["sign"]["steps"] if "attest" in s.get("uses", "")]
    assert len(steps) == 2
    for step in steps:
        assert step["with"]["subject-name"] == "${{ needs.plan.outputs.chart }}"
        assert step["with"]["subject-digest"] == "${{ steps.checked.outputs.digest }}"
        assert step["with"]["push-to-registry"] is True


def test_the_example_caller_calls_the_chart_after_the_images():
    blocks = re.findall(r"```yaml\n(.*?)```", (ROOT / "docs/README.md").read_text(), re.S)
    found = [yaml.safe_load(b) for b in blocks if NAME + "@v" in b]
    one, several = (c["jobs"]["chart"] for c in found)
    assert one["needs"] == "images"
    assert several["with"] == {"charts-folder": "charts"}
    assert found[1][True]["push"] == {"tags": ["*-v[0-9]*"]}
    assert several["permissions"] == one["permissions"]
    job = one
    order = ["read", "write"]
    wanted: dict[str, str] = {}
    for body in JOBS.values():
        for scope, level in body["permissions"].items():
            wanted[scope] = max(level, wanted.get(scope, "read"), key=order.index)
    assert job["permissions"] == wanted


# ---------------------------------------------------------------- the scripts


def script(name: str, command: str, tmp_path: Path, cwd: Path | None = None, **env: str):
    out = tmp_path / "out"
    out.write_text("")
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / name), command],
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), **env},
        cwd=cwd or tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    values = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
    return done, values


def trigger(tmp_path, file=NAME, **change):
    env = {
        "EVENT_NAME": "push",
        "REF": TAG,
        "DEFAULT_BRANCH": "main",
        "WORKFLOW_REF": f"{CALL}@refs/tags/v1.0.0",
        "WORKFLOW_FILE": file,
        "VISIBILITY": "public",
        "REPOSITORY": "Acme/Shop",
    } | change
    return script("image_release.py", "trigger", tmp_path, **env)


def test_the_trigger_rules_are_those_of_the_images(tmp_path):
    done, out = trigger(tmp_path)
    assert done.returncode == 0, done.stdout
    assert (out["identity"], out["candidate"], out["prefix"]) == (
        f"https://github.com/{CALL}@refs/tags/v1.0.0",
        "false",
        "ghcr.io/acme/shop/",
    )
    for change in (
        {"EVENT_NAME": "pull_request"},
        {"REF": "refs/heads/feature"},
        {"WORKFLOW_REF": f"{CALL}@refs/heads/main"},
        {"VISIBILITY": "private"},
    ):
        assert trigger(tmp_path, **change)[0].returncode == 1
    step = JOBS["plan"]["steps"][0]
    assert step["with"]["workflow"] == NAME


def test_neither_workflow_passes_the_trigger_of_the_other(tmp_path):
    assert trigger(tmp_path, file="")[0].returncode == 1
    image = CALL.replace("chart-release", "build-sign-attest")
    assert trigger(tmp_path, WORKFLOW_REF=f"{image}@refs/tags/v1.0.0")[0].returncode == 1
    assert trigger(tmp_path, file="ci.yml")[0].returncode == 1


def project(tmp_path: Path, chart: str = "name: app\n") -> Path:
    folder = tmp_path / "project"
    (folder / "charts/app").mkdir(parents=True, exist_ok=True)
    (folder / "charts/app/Chart.yaml").write_text(chart)
    return folder


def plan(tmp_path, ref=TAG, candidate="false", folder=None, **change):
    env = {
        "REF": ref,
        "CANDIDATE": candidate,
        "RUN_ID": "77",
        "RUN_ATTEMPT": "2",
        "PREFIX": "ghcr.io/acme/shop/",
        "CHART_DIRECTORY": "charts/app",
    } | change
    return script("chart_release.py", "plan", tmp_path, folder or project(tmp_path), **env)


@pytest.mark.parametrize(
    ("ref", "candidate", "version"),
    [
        ("refs/tags/v1.2.3", "false", "1.2.3"),
        ("refs/tags/v1.2.3-rc.1", "false", "1.2.3-rc.1"),
        ("refs/tags/v1.2.3-0a.x-y", "false", "1.2.3-0a.x-y"),
        ("refs/tags/v1.2.3", "true", "1.2.3-candidate.77.2"),
        ("refs/tags/v1.2.3-rc.1", "true", "1.2.3-rc.1-candidate.77.2"),
        (MAIN, "true", "0.0.0-candidate.77.2"),
    ],
)
def test_the_version_of_a_tag_and_of_a_candidate(tmp_path, ref, candidate, version):
    done, out = plan(tmp_path, ref, candidate)
    assert done.returncode == 0, done.stdout
    assert (out["release"], out["version"]) == ("true", version)
    assert (out["name"], out["chart"], out["registry"]) == (
        "app",
        CHART,
        "ghcr.io/acme/shop/charts",
    )
    assert out["profile"] == "standard"


@pytest.mark.parametrize(
    "tag",
    [
        "v1.2",
        "v01.2.3",
        "v1.2.3+build",
        "v1.2.3-01",
        "v1.2.3-",
        "v1.2.3-a..b",
        "v1",
        "v" + "1" * 130,
    ],
)
@pytest.mark.parametrize("candidate", ["false", "true"])
def test_a_tag_that_is_no_version_is_refused(tmp_path, tag, candidate):
    done, out = plan(tmp_path, f"refs/tags/{tag}", candidate)
    assert done.returncode == 1 and done.stdout.startswith("::error::") and not out


def test_the_default_branch_publishes_no_chart_and_says_so(tmp_path):
    summary = tmp_path / "summary"
    done, out = plan(tmp_path, MAIN, folder=tmp_path, GITHUB_STEP_SUMMARY=str(summary))
    assert done.returncode == 0 and out == {"release": "false"}
    assert "No chart is published" in done.stdout and "No chart is published" in summary.read_text()


@pytest.mark.parametrize("name", ["App", "a/b", "a_b", "", "[1]"])
def test_a_chart_name_that_is_no_repository_name_is_refused(tmp_path, name):
    done, out = plan(tmp_path, folder=project(tmp_path, f"name: {name}\n"))
    assert done.returncode == 1 and not out


def test_the_chart_s_folder_is_one_of_the_project(tmp_path):
    folder = project(tmp_path)
    (folder / "link").symlink_to(folder / "charts/app")
    for directory in ("../project/charts/app", str(folder / "charts/app/.."), "link", "/etc"):
        done, out = plan(tmp_path, folder=folder, CHART_DIRECTORY=directory)
        assert done.returncode == 1 and not out, directory


def test_the_profile_is_the_project_s(tmp_path):
    folder = project(tmp_path)
    (folder / "project.yaml").write_text("profile: production\n")
    assert plan(tmp_path, folder=folder)[1]["profile"] == "production"
    (folder / "project.yaml").write_text("profile: none\n")
    assert plan(tmp_path, folder=folder)[0].returncode == 1


def manifest(**change) -> dict:
    layer = {
        "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
        "digest": "sha256:" + PACKED,
    }
    return {
        "config": {"mediaType": "application/vnd.cncf.helm.config.v1+json"},
        "layers": [layer],
    } | change


LAYER = manifest()["layers"][0]


def sign(tmp_path, found=None, summary=None, **change):
    (tmp_path / "manifest.json").write_text(json.dumps(manifest() if found is None else found))
    (tmp_path / "tests").mkdir(exist_ok=True)
    statement = {"result": "passed", "mode": "required", "profile": "standard", "commit": SHA}
    (tmp_path / "tests/test-summary.json").write_text(json.dumps(statement | (summary or {})))
    env = {
        "MANIFEST": str(tmp_path / "manifest.json"),
        "DIGEST": DIGEST,
        "PACKAGE_SHA256": PACKED,
        "TESTS_DIR": str(tmp_path / "tests"),
        "COMMIT": SHA,
        "PROFILE": "standard",
        "CANDIDATE": "false",
    } | change
    return script("chart_release.py", "sign-inputs", tmp_path, **env)


def test_the_pushed_chart_that_is_the_package_is_signed(tmp_path):
    done, out = sign(tmp_path)
    assert done.returncode == 0, done.stdout
    assert out == {"digest": DIGEST, "test-summary": str(tmp_path / "tests/test-summary.json")}


@pytest.mark.parametrize(
    "found",
    [
        manifest(config={"mediaType": "application/vnd.oci.image.config.v1+json"}),
        manifest(config=None),
        manifest(layers=[]),
        manifest(layers=[LAYER, LAYER]),
        manifest(layers=[LAYER, {"mediaType": "other", "digest": DIGEST}]),
        manifest(layers=[LAYER | {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]),
        manifest(layers=[LAYER | {"digest": DIGEST}]),
    ],
    ids=["image", "no-config", "none", "twice", "more", "other-layer", "other-bytes"],
)
def test_a_manifest_that_is_not_the_packaged_chart_is_never_signed(tmp_path, found):
    done, out = sign(tmp_path, found)
    assert done.returncode == 1 and not out, done.stdout


@pytest.mark.parametrize(
    "change",
    [{"result": "failed"}, {"commit": "f" * 40}, {"profile": "lite"}, {"candidate": True}],
)
def test_a_test_summary_that_does_not_fit_stops_signing(tmp_path, change):
    done, out = sign(tmp_path, summary=change)
    assert done.returncode == 1 and not out


@pytest.mark.parametrize("change", [{"DIGEST": "latest"}, {"PACKAGE_SHA256": ""}])
def test_signing_takes_well_formed_outputs_alone(tmp_path, change):
    assert sign(tmp_path, **change)[0].returncode == 1


# ---------------------------------------------------------------- the real helm, offline

TOOLS = ROOT / ".tools" / "bin"
needs_helm = pytest.mark.skipif(
    not (TOOLS / "helm").exists() and shutil.which("helm") is None, reason="no helm"
)


def shell(cwd: Path, *arguments: str):
    return subprocess.run(
        ["bash", str(ROOT / "scripts/ci/chart-release.sh"), *arguments],
        cwd=cwd,
        env={"PATH": f"{TOOLS}:{os.environ['PATH']}", "TMPDIR": str(cwd)},
        capture_output=True,
        text=True,
        check=False,
    )


CHART_YAML = "apiVersion: v2\nname: app\nversion: 0.1.0\nappVersion: '0.1.0'\n"
DEPENDENCY = (
    "dependencies:\n  - name: lib\n    version: 1.0.0\n    repository: https://example.invalid\n"
)


@needs_helm
def test_the_real_package_has_the_version_of_the_release_and_passes_the_check(tmp_path):
    folder = project(tmp_path, CHART_YAML + DEPENDENCY)
    vendored = folder / "charts/app/charts/lib"
    vendored.mkdir(parents=True)
    (vendored / "Chart.yaml").write_text("apiVersion: v2\nname: lib\nversion: 1.0.0\n")
    (folder / "charts/app/Chart.lock").write_text("dependencies: []\n")
    done = shell(folder, "package", "charts/app", "app", "2.0.0-rc.1", str(tmp_path / "out"))
    assert done.returncode == 0, done.stderr
    package = tmp_path / "out/app-2.0.0-rc.1.tgz"
    with tarfile.open(package) as archive:
        chart = yaml.safe_load(io.TextIOWrapper(archive.extractfile("app/Chart.yaml")))
    assert (chart["version"], chart["appVersion"]) == ("2.0.0-rc.1", "2.0.0-rc.1")
    checked = shell(folder, "check", str(package), "app", "2.0.0-rc.1", done.stdout.strip())
    assert checked.returncode == 0, checked.stderr


@needs_helm
def test_a_dependency_that_is_not_vendored_is_refused_and_nothing_is_fetched(tmp_path):
    folder = project(tmp_path, CHART_YAML + DEPENDENCY)
    done = shell(folder, "package", "charts/app", "app", "1.0.0", str(tmp_path / "out"))
    assert done.returncode == 1 and "the dependency lib is not vendored" in done.stderr
    assert not (tmp_path / "out").exists()


# ---------------------------------------------------------------- one of several charts

TENANT = "refs/tags/tenant-v1.2.3"
TENANT_YAML = "apiVersion: v2\nname: tenant\nversion: 1.2.3\n"


def several(tmp_path: Path, chart: str = TENANT_YAML, at: str = "charts/tenant") -> Path:
    folder = tmp_path / "several"
    (folder / at).mkdir(parents=True, exist_ok=True)
    (folder / at / "Chart.yaml").write_text(chart)
    return folder


def plan_one(tmp_path, ref=TENANT, candidate="false", folder=None, **change):
    change = {"CHARTS_FOLDER": "charts"} | change
    return plan(tmp_path, ref, candidate, folder or several(tmp_path), **change)


@pytest.mark.parametrize(
    ("ref", "charts", "at", "name", "version"),
    [
        (TENANT, "charts", "charts/tenant", "tenant", "1.2.3"),
        (TENANT, ".", "tenant", "tenant", "1.2.3"),
        (
            "refs/tags/secret-store-v1.0.0-rc.2",
            "a/b",
            "a/b/secret-store",
            "secret-store",
            "1.0.0-rc.2",
        ),
        ("refs/tags/vault-v2.0.0", "charts", "charts/vault", "vault", "2.0.0"),
        ("refs/tags/a-v2-v1.0.0", "charts", "charts/a-v2", "a-v2", "1.0.0"),
    ],
)
def test_the_tag_names_the_chart(tmp_path, ref, charts, at, name, version):
    folder = several(tmp_path, f"name: {name}\nversion: {version}\n", at)
    done, out = plan_one(tmp_path, ref, folder=folder, CHARTS_FOLDER=charts)
    assert done.returncode == 0, done.stdout
    assert out == {
        "release": "true",
        "release-ref": ref,
        "chart-directory": at,
        "version": version,
        "name": name,
        "registry": "ghcr.io/acme/shop",
        "chart": f"ghcr.io/acme/shop/{name}",
        "profile": "standard",
    }


def test_a_candidate_of_one_chart(tmp_path):
    done, out = plan_one(tmp_path, candidate="true")
    assert done.returncode == 0, done.stdout
    assert out["version"] == "1.2.3-candidate.77.2"


def test_without_charts_folder_the_plan_names_the_chart_directory(tmp_path):
    done, out = plan(tmp_path)
    assert done.returncode == 0, done.stdout
    assert out["chart-directory"] == "charts/app" and "release-ref" not in out


@pytest.mark.parametrize("candidate", ["false", "true"])
def test_the_default_branch_publishes_no_chart_of_several(tmp_path, candidate):
    done, out = plan_one(tmp_path, MAIN, candidate)
    assert done.returncode == 0 and out == {"release": "false"}
    assert "No chart is published" in done.stdout


def refused(done, out, words):
    assert done.returncode == 1 and not out, done.stdout
    assert done.stdout.startswith("::error::") and words in done.stdout, done.stdout


@pytest.mark.parametrize(
    "tag",
    [
        "v1.2.3",
        "v1.2.3-rc.1",
        "tenant-v1.2",
        "tenant-v01.2.3",
        "tenant-v1.2.3-beta.1",
        "tenant-v1.2.3-rc.01",
        "tenant-v1.2.3+build",
        "Tenant-v1.2.3",
        "tenant--x-v1.2.3",
        "-tenant-v1.2.3",
        "tenant--v1.2.3",
        "1tenant-v1.2.3",
        "ten_ant-v1.2.3",
        "a/tenant-v1.2.3",
        "../tenant-v1.2.3",
        "tenant-v1.2.3\n",
    ],
)
def test_a_tag_that_names_no_chart_is_refused(tmp_path, tag):
    refused(*plan_one(tmp_path, f"refs/tags/{tag}"), "NAME-vX.Y.Z")


@pytest.mark.parametrize("ref", ["refs/pull/1/merge", "tenant-v1.2.3"])
def test_another_ref_is_refused(tmp_path, ref):
    refused(*plan_one(tmp_path, ref), "NAME-vX.Y.Z")


def test_a_tag_without_a_chart_of_its_name_is_refused(tmp_path):
    refused(*plan_one(tmp_path, "refs/tags/other-v1.2.3"), "charts/other/Chart.yaml")


def test_a_chart_of_another_name_is_refused(tmp_path):
    folder = several(tmp_path, "name: app-lib\nversion: 1.2.3\n")
    refused(*plan_one(tmp_path, folder=folder), "name in Chart.yaml")


@pytest.mark.parametrize("version", ["1.2.4", "1.2.3-rc.1", "v1.2.3", "1.2", None])
def test_a_chart_of_another_version_is_refused(tmp_path, version):
    line = "" if version is None else f"version: {version}\n"
    folder = several(tmp_path, f"name: tenant\n{line}")
    refused(*plan_one(tmp_path, folder=folder), "version in Chart.yaml")


@pytest.mark.parametrize("ref", [TENANT, MAIN])
def test_both_inputs_are_refused(tmp_path, ref):
    refused(*plan_one(tmp_path, ref, CHART_DIRECTORY="charts/tenant"), "not both")


@pytest.mark.parametrize(
    "charts", ["..", "../several/charts", "/etc", "charts/../charts", "charts/", "./charts"]
)
def test_a_charts_folder_that_is_a_path_trick_is_refused(tmp_path, charts):
    refused(*plan_one(tmp_path, CHARTS_FOLDER=charts), "charts-folder")


@pytest.mark.parametrize("what", ["folder", "chart", "file"])
def test_a_linked_chart_is_refused(tmp_path, what):
    folder = several(tmp_path, at="real/tenant")
    if what == "folder":
        (folder / "charts").symlink_to(folder / "real")
    elif what == "chart":
        (folder / "charts").mkdir()
        (folder / "charts/tenant").symlink_to(folder / "real/tenant")
    else:
        (folder / "charts/tenant").mkdir(parents=True)
        (folder / "charts/tenant/Chart.yaml").symlink_to(folder / "real/tenant/Chart.yaml")
    refused(*plan_one(tmp_path, folder=folder), "link")


def test_the_trigger_takes_the_tag_of_one_chart_only_with_charts_folder(tmp_path):
    done, _ = trigger(tmp_path, REF=TENANT, CHARTS_FOLDER="charts")
    assert done.returncode == 0, done.stdout
    assert trigger(tmp_path, REF=MAIN, CHARTS_FOLDER="charts")[0].returncode == 0
    for ref in (TAG, "refs/heads/feature", "refs/tags/nightly", "refs/tags/tenant-v1"):
        refused(*trigger(tmp_path, REF=ref, CHARTS_FOLDER="charts"), "NAME-vX.Y.Z")
    for event in ("workflow_dispatch", "pull_request"):
        change = {"EVENT_NAME": event, "REF": TENANT, "CHARTS_FOLDER": "charts"}
        assert trigger(tmp_path, **change)[0].returncode == 1
    assert trigger(tmp_path, REF=TENANT)[0].returncode == 1
    image = CALL.replace("chart-release", "build-sign-attest")
    change = {"REF": TENANT, "WORKFLOW_REF": f"{image}@refs/tags/v1.0.0", "CHARTS_FOLDER": "charts"}
    assert trigger(tmp_path, file="", **change)[0].returncode == 1


def release(tmp_path, ref: str, charts: str) -> tuple[str, dict]:
    """The plan job's two checks, then the workflow's own conditions on their answers."""
    done, out = trigger(tmp_path, REF=ref, CHARTS_FOLDER=charts)
    if done.returncode == 0:
        folder = several(tmp_path)
        (folder / "charts/app").mkdir(exist_ok=True)
        (folder / "charts/app/Chart.yaml").write_text("name: app\n")
        done, out = plan_one(tmp_path, ref, folder=folder, CHARTS_FOLDER=charts)
    failed = ("plan",) if done.returncode else ()
    results = simulate(
        ref=ref,
        fail=failed,
        release=out.get("release", ""),
        folder=charts,
        accepted=out.get("release-ref", ""),
    )
    return results["plan"], results


@pytest.mark.parametrize(
    ("ref", "charts", "planned", "releases"),
    [
        (TAG, "", "success", True),
        (TENANT, "charts", "success", True),
        (TENANT, "", "failure", False),
        ("refs/tags/vault-v1.0.0", "", "failure", False),
        (TAG, "charts", "failure", False),
        (MAIN, "", "success", False),
        (MAIN, "charts", "success", False),
    ],
    ids=["v-tag", "name-tag", "name-tag-old", "v-name-old", "v-tag-new", "branch", "branch-new"],
)
def test_what_runs_on_a_push(tmp_path, ref, charts, planned, releases):
    outcome, results = release(tmp_path, ref, charts)
    assert outcome == planned
    expected = "success" if releases else "skipped"
    assert {results[job] for job in AFTER} == {expected}


@pytest.mark.parametrize("ref", ["refs/tags/other-v1.2.3", "refs/heads/feature", TAG])
def test_a_name_tag_opens_push_and_sign_for_the_accepted_ref_alone(ref):
    results = simulate(ref=ref, folder="charts", accepted=TENANT)
    assert results["push"] == results["sign"] == "skipped"


@pytest.mark.parametrize("folder", ["", "charts"])
@pytest.mark.parametrize("result", ["success", "failure", "skipped", "cancelled"])
@pytest.mark.parametrize(
    ("event", "ref"),
    [("push", TAG), ("push", TENANT), ("push", MAIN), ("workflow_dispatch", TAG)],
)
def test_a_tag_push_without_a_verified_chart_is_red(folder, result, event, ref):
    step = JOBS["report"]["steps"][1]
    values = {"ref": ref, "github.event_name": event, "needs.verify.result": result}
    red = event == "push" and ref.startswith("refs/tags/") and result != "success"
    assert holds(step["if"], values | {"inputs.charts-folder": folder}) is red
    done = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, check=False)
    assert done.returncode == 1 and b"::error::" in done.stdout


def test_the_jobs_get_the_plan_s_folder_and_the_verification_the_tag():
    (package,) = [s for s in JOBS["package"]["steps"] if s.get("id") == "package"]
    assert package["with"]["chart-directory"] == "${{ needs.plan.outputs.chart-directory }}"
    assert package["with"]["keep-app-version"] == "${{ inputs.charts-folder != '' }}"
    (verify,) = JOBS["verify"]["steps"]
    assert (
        verify["with"]["source-tag"] == "${{ inputs.charts-folder != '' && github.ref_name || '' }}"
    )
    for job, step in (("plan", "release"), ("plan", "chart")):
        (found,) = [s for s in JOBS[job]["steps"] if s.get("id") == step]
        assert found["with"]["charts-folder"] == "${{ inputs.charts-folder }}"
    assert ON["workflow_call"]["inputs"]["charts-folder"]["default"] == ""
    for name, variable, value in (
        ("check-release", "CHARTS_FOLDER", "inputs.charts-folder"),
        ("plan-chart", "CHARTS_FOLDER", "inputs.charts-folder"),
        ("package-chart", "KEEP_APP_VERSION", "inputs.keep-app-version"),
        ("verify-release-chart", "SOURCE_TAG", "inputs.source-tag"),
    ):
        found = [s["env"][variable] for s in action_steps(name) if variable in s.get("env", {})]
        assert found == ["${{ " + value + " }}"], name
    plan_chart = yaml.safe_load((ACTIONS / "plan-chart/action.yml").read_text())["outputs"]
    for output in ("release-ref", "chart-directory"):
        assert plan_chart[output]["value"] == "${{ steps.plan.outputs." + output + " }}"
        assert JOBS["plan"]["outputs"][output] == "${{ steps.chart.outputs." + output + " }}"


def images(tmp_path: Path, text: str) -> Path:
    folder = several(tmp_path)
    (folder / ".github").mkdir()
    (folder / ".github/container-images.yml").write_text(text)
    return folder


@pytest.mark.parametrize(
    "repository",
    ["ghcr.io/acme/shop/tenant", "ghcr.io/${OWNER}/${REPO}/tenant", "ghcr.io/${OWNER}/shop/tenant"],
)
def test_a_chart_with_the_package_of_an_image_is_refused(tmp_path, repository):
    text = (
        f"images:\n  - id: a\n    repository: ghcr.io/acme/shop/api\n  - repository: {repository}\n"
    )
    refused(*plan_one(tmp_path, folder=images(tmp_path, text)), "is an image of this repository")


def test_images_of_other_names_leave_the_chart_alone(tmp_path):
    text = "images:\n  - repository: ghcr.io/${OWNER}/${REPO}/tenant-api\n"
    done, out = plan_one(tmp_path, folder=images(tmp_path, text))
    assert done.returncode == 0 and out["release"] == "true", done.stdout


@pytest.mark.parametrize(
    "text",
    [
        "images: [",
        "",
        "[]\n",
        "images: {}\n",
        "images: [a]\n",
        "images:\n  - id: a\n",
        "images:\n  - repository: ghcr.io/${NAME}/tenant\n",
    ],
)
def test_a_list_of_images_that_cannot_be_read_is_refused(tmp_path, text):
    refused(*plan_one(tmp_path, folder=images(tmp_path, text)), "container-images.yml")


def test_a_dangling_list_of_images_is_refused(tmp_path):
    folder = several(tmp_path)
    (folder / ".github").mkdir()
    (folder / ".github/container-images.yml").symlink_to(folder / "gone")
    refused(*plan_one(tmp_path, folder=folder), "container-images.yml")


@needs_helm
@pytest.mark.parametrize("app", ["appVersion: '7.8'\n", ""], ids=["kept", "none"])
def test_the_real_package_of_one_chart_leaves_the_app_version(tmp_path, app):
    folder = several(tmp_path, TENANT_YAML + app, "tenant")
    out = tmp_path / "out"
    done = subprocess.run(
        [
            "bash",
            str(ROOT / "scripts/ci/chart-release.sh"),
            "package",
            "tenant",
            "tenant",
            "1.2.3",
            str(out),
        ],
        cwd=folder,
        env={
            "PATH": f"{TOOLS}:{os.environ['PATH']}",
            "TMPDIR": str(folder),
            "KEEP_APP_VERSION": "true",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    with tarfile.open(out / "tenant-1.2.3.tgz") as archive:
        chart = yaml.safe_load(io.TextIOWrapper(archive.extractfile("tenant/Chart.yaml")))
    assert chart["version"] == "1.2.3"
    assert chart.get("appVersion") == ("7.8" if app else None)
