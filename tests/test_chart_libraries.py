"""scripts/chart_libraries.py: the committed chart library is the signed one. No network: curl,
cosign and sleep are stand-ins on PATH; the registry is a folder of manifests and signatures."""

import hashlib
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
from test_plan_run import commit, git

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "chart_libraries.py"
OCI = "oci://ghcr.io/acme/charts"
SOURCE = "acme/charts"
ENTRY = {"name": "app-lib", "repository": OCI, "source": SOURCE}
SIGNER = (
    "https://github.com/lodestar-platform/pipelines/.github/workflows/"
    "reusable-chart-release.yml@refs/tags/v1.4.0"
)

FAKE = r"""#!/usr/bin/env python3
import hashlib, json, os, re, sys
from pathlib import Path

registry = Path(__file__).resolve().parents[1] / "registry"
tool, words = Path(sys.argv[0]).name, sys.argv[1:]
with (registry / "calls").open("a") as log:
    log.write(tool + " " + " ".join(words) + "\n")
if tool == "sleep":
    sys.exit(0)
if (registry / "down").exists():
    print(f"curl: (6) Could not resolve host: ghcr.io" if tool == "curl" else
          "Error: dial tcp: i/o timeout", file=sys.stderr)
    sys.exit(6 if tool == "curl" else 1)
if tool == "curl":
    url, out = words[-1], Path(words[words.index("-o") + 1])
    if url.startswith("https://ghcr.io/token?"):
        out.write_text(json.dumps({"token": "anonymous"}))
        sys.exit(0)
    repo, version = re.fullmatch(r"https://ghcr.io/v2/(.+)/manifests/(.+)", url).groups()
    found = registry / f"{repo.replace('/', '_')}_{version}.json"
    if not found.exists():
        print("curl: (22) The requested URL returned error: 404", file=sys.stderr)
        sys.exit(22)
    out.write_bytes(found.read_bytes())
    sys.exit(0)
assert tool == "cosign" and words[0] == "verify", words
flags = dict(zip(words[2::2], words[3::2]))
assert flags["--certificate-oidc-issuer"] == "https://token.actions.githubusercontent.com"
for signature in json.loads((registry / "signatures").read_text()):
    if (signature["image"] == words[1]
            and re.search(flags["--certificate-identity-regexp"], signature["signer"])
            and flags["--certificate-github-workflow-repository"] == signature["repository"]
            and flags["--certificate-github-workflow-ref"] == signature["ref"]):
        sys.exit(0)
print("Error: no matching signatures", file=sys.stderr)
sys.exit(12)
"""


def package(name="app-lib", version="0.1.0", inner=None, members=None) -> bytes:
    chart = inner or f"apiVersion: v2\nname: {name}\nversion: {version}\ntype: library\n"
    members = members or [(f"{name}/Chart.yaml", chart), (f"{name}/templates/_a.tpl", "x\n")]
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as packed:
        for path, text in members:
            info = tarfile.TarInfo(path)
            if text is None:
                info.type, info.linkname = tarfile.SYMTYPE, "Chart.yaml"
                packed.addfile(info)
            else:
                info.size = len(text.encode())
                packed.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


def dependency(name="app-lib", version="0.1.0", repository=OCI, **more) -> dict:
    return {"name": name, "version": version, "repository": repository, **more}


class Project:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.root = tmp / "project"
        self.chart = self.root / "charts/app"
        (self.chart / "charts").mkdir(parents=True)
        self.registry = tmp / "registry"
        self.registry.mkdir()
        (tmp / "bin").mkdir()
        for tool in ("curl", "cosign", "sleep"):
            (tmp / "bin" / tool).write_text(FAKE)
            (tmp / "bin" / tool).chmod(0o755)
        self.signatures: list[dict] = []
        self.declare([dependency()])
        self.settings([ENTRY])
        self.data = package()
        self.vendor(self.data)
        self.publish(self.data)

    def declare(self, dependencies, lock="same", **more):
        chart = {"apiVersion": "v2", "name": "app", "version": "1.0.0", **more}
        if dependencies is not None:
            chart["dependencies"] = dependencies
        (self.chart / "Chart.yaml").write_text(yaml.safe_dump(chart))
        if lock == "same":
            keep = ("name", "version", "repository")
            lock = [{k: d[k] for k in keep if k in d} for d in dependencies or []]
        path = self.chart / "Chart.lock"
        path.unlink(missing_ok=True)
        if lock is not None:
            data = {"dependencies": lock, "digest": "sha256:0", "generated": "2026-01-01T00:00:00Z"}
            path.write_text(yaml.safe_dump(data))

    def settings(self, libraries):
        chart = {} if libraries is None else {"chart": {"libraries": libraries}}
        (self.root / "project.yaml").write_text(yaml.safe_dump({"name": "svc", **chart}))

    def vendor(self, data, file="app-lib-0.1.0.tgz"):
        (self.chart / "charts" / file).write_bytes(data)

    def publish(self, data, version="0.1.0", layers=None, **signature):
        layer = {
            "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "size": len(data),
        }
        config = {"mediaType": "application/vnd.cncf.helm.config.v1+json"}
        manifest = json.dumps(
            {"schemaVersion": 2, "config": config, "layers": layers or [layer]}
        ).encode()
        (self.registry / f"acme_charts_app-lib_{version}.json").write_bytes(manifest)
        digest = hashlib.sha256(manifest).hexdigest()
        if signature.pop("signed", True):
            self.signatures = [
                {
                    "image": f"ghcr.io/acme/charts/app-lib@sha256:{digest}",
                    "signer": SIGNER,
                    "repository": SOURCE,
                    "ref": f"refs/tags/app-lib-v{version}",
                    **signature,
                }
            ]
        else:
            self.signatures = []
        (self.registry / "signatures").write_text(json.dumps(self.signatures))

    def run(self, *args, **env):
        env = {
            "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.tmp),
            "EVENT_NAME": "push",
            "DEFAULT_BRANCH": "main",
            **env,
        }
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def calls(self) -> str:
        path = self.registry / "calls"
        return path.read_text() if path.exists() else ""


@pytest.fixture
def project(tmp_path):
    return Project(tmp_path)


def passed(done):
    assert done.returncode == 0, done.stdout + done.stderr


def refused(done, *says):
    assert done.returncode == 1, done.stdout + done.stderr
    assert "::error::" in done.stdout
    for text in says:
        assert text in done.stdout, done.stdout


def test_the_signed_package_passes(project):
    done = project.run(CHART_DIRECTORY="charts/app")
    passed(done)
    assert "app-lib 0.1.0" in done.stdout and SOURCE in done.stdout
    cosign = [c for c in project.calls().splitlines() if c.startswith("cosign")]
    assert len(cosign) == 1 and "@sha256:" in cosign[0]
    assert "--certificate-github-workflow-ref refs/tags/app-lib-v0.1.0" in cosign[0]


def test_the_identity_is_that_of_the_image_check():
    shell = (ROOT / "scripts/verify-image.sh").read_text()
    assert "@refs/tags/v${NUMBER}\\\\.${NUMBER}\\\\.${NUMBER}\\$" in shell
    assert "reusable-chart-release.yml" in SCRIPT.read_text()


def test_a_chart_without_dependencies_uses_no_network(project):
    project.declare(None, lock=None)
    shutil.rmtree(project.chart / "charts")
    done = project.run(EVENT_NAME="pull_request", BASE_SHA="")
    passed(done)
    assert "no dependencies" in done.stdout and project.calls() == ""


def test_a_project_without_a_chart_passes(project):
    shutil.rmtree(project.root / "charts")
    passed(project.run())
    assert project.calls() == ""


def test_the_named_chart_must_be_one_that_was_checked(project):
    refused(project.run(CHART_DIRECTORY="charts/other"), "charts/other")
    (project.root / "linked").symlink_to("charts/app")
    refused(project.run(), "link")


def test_an_unsigned_package(project):
    project.publish(project.data, signed=False)
    refused(project.run(), "app-lib", "no matching signatures")


@pytest.mark.parametrize(
    "signature",
    [
        {"signer": SIGNER.replace("chart-release", "build-sign-attest")},
        {"signer": SIGNER.replace("@refs/tags/v1.4.0", "@refs/heads/main")},
        {"signer": SIGNER.replace("v1.4.0", "v1.4.0-rc.1")},
        {"repository": "evil/charts"},
        {"ref": "refs/tags/tenant-v1.0.0"},
        {"ref": "refs/heads/main"},
    ],
    ids=["another-workflow", "a-branch", "a-candidate", "another-repository", "tenant", "main"],
)
def test_another_signer_repository_or_ref(project, signature):
    project.publish(project.data, **signature)
    refused(project.run(), "app-lib", "no matching signatures")


def test_changed_content(project):
    project.vendor(project.data + b"x")
    refused(project.run(), "app-lib", "not the signed")


def test_a_manifest_with_more_than_the_chart(project):
    layer = {"mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip"}
    project.publish(project.data, layers=[layer, layer])
    refused(project.run(), "app-lib", "one chart")


def test_a_version_that_is_not_published(project):
    project.declare([dependency(version="0.2.0")])
    (project.chart / "charts/app-lib-0.1.0.tgz").unlink()
    project.vendor(package(version="0.2.0"), "app-lib-0.2.0.tgz")
    refused(project.run(), "app-lib", "404")


def test_no_network(project):
    (project.registry / "down").touch()
    refused(project.run(), "app-lib", "Could not resolve host")
    assert project.calls().count("curl ") == 3


def test_the_setting_removed_while_the_dependency_stays(project):
    for libraries in (None, [], [{**ENTRY, "name": "other"}], [{**ENTRY, "repository": OCI + "2"}]):
        project.settings(libraries)
        refused(project.run(), "app-lib", "chart.libraries")
    assert project.calls() == ""


@pytest.mark.parametrize(
    "libraries",
    [
        "app-lib",
        [{"name": "app-lib"}],
        [{**ENTRY, "signer": "x"}],
        [{**ENTRY, "repository": "oci://example.org/acme/charts"}],
        [{**ENTRY, "source": "acme"}],
        [ENTRY, {**ENTRY, "source": "evil/charts"}],
    ],
)
def test_a_setting_that_cannot_be_read(project, libraries):
    project.settings(libraries)
    refused(project.run(), "chart.libraries")


def pull_request(project, base_libraries, ref="main"):
    """The base holds these libraries; the checkout holds the right one."""
    git(project.root, "init", "-q", "-b", "main")
    project.settings(base_libraries)
    base = commit(project.root, {})
    git(project.root, "update-ref", "refs/remotes/origin/main", base)
    project.settings([ENTRY])
    commit(project.root, {})
    return {"EVENT_NAME": "pull_request", "BASE_SHA": base, "BASE_REF": ref}


def test_a_pull_request_takes_a_library_that_the_base_names(project):
    passed(project.run(**pull_request(project, [ENTRY])))


@pytest.mark.parametrize(
    "base", [None, [], [{**ENTRY, "source": "acme/other"}]], ids=["no-block", "empty", "other"]
)
def test_the_setting_only_in_the_pull_request(project, base):
    refused(project.run(**pull_request(project, base)), "app-lib", "merge the setting first")


def test_a_pull_request_to_another_branch_needs_the_entry_on_the_default_branch_too(project):
    git(project.root, "init", "-q", "-b", "main")
    project.settings([])
    main = commit(project.root, {})
    git(project.root, "update-ref", "refs/remotes/origin/main", main)
    project.settings([ENTRY])
    feature = commit(project.root, {})
    git(project.root, "update-ref", "refs/remotes/origin/feature", feature)
    commit(project.root, {"note": "x\n"})
    env = {"EVENT_NAME": "pull_request", "BASE_SHA": feature, "BASE_REF": "feature"}
    refused(project.run(**env), "app-lib", "merge the setting first")
    git(project.root, "update-ref", "refs/remotes/origin/main", feature)
    passed(project.run(**env))


def test_no_readable_base(project):
    pull_request(project, [ENTRY])
    refused(project.run(EVENT_NAME="pull_request", BASE_SHA="", BASE_REF="main"), "BASE_SHA")
    refused(project.run(EVENT_NAME="pull_request_target"), "event")


@pytest.mark.parametrize(
    "repository", ["file://../lib", "https://acme.example/charts", "@acme", ""]
)
def test_a_repository_that_is_no_oci_address(project, repository):
    project.declare([dependency(repository=repository)])
    refused(project.run(), "app-lib", "oci://")


@pytest.mark.parametrize("version", ["^0.1.0", "0.1.x", ">=0.1.0", "v0.1.0", "*", "0.1"])
def test_a_range(project, version):
    project.declare([dependency(version=version)])
    refused(project.run(), "app-lib", "exact version")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("alias", "x"),
        ("condition", "x.on"),
        ("tags", ["x"]),
        ("import-values", ["x"]),
        ("enabled", False),
        ("Alias", "x"),
    ],
)
def test_a_key_of_a_dependency_that_changes_what_is_loaded(project, key, value):
    project.declare([dependency(**{key: value})])
    refused(project.run(), "app-lib", key)


@pytest.mark.parametrize("key", ["Dependencies", "dependencieſ", "extra"])
def test_a_key_of_chart_yaml_that_helm_may_read_and_this_does_not(project, key):
    project.declare(None, lock=None, **{key: [dependency(repository="https://x.invalid")]})
    shutil.rmtree(project.chart / "charts")
    refused(project.run(), "Chart.yaml")


def test_the_old_form_of_dependencies(project):
    for file in ("requirements.yaml", "requirements.lock"):
        (project.chart / file).write_text("dependencies: []\n")
        refused(project.run(), file)
        (project.chart / file).unlink()
    project.declare([dependency()], apiVersion="v1")
    refused(project.run(), "apiVersion")


@pytest.mark.parametrize(
    "lock",
    [
        None,
        [],
        [dependency(version="0.0.9")],
        [dependency(repository=OCI + "2")],
        [dependency(), dependency("other")],
    ],
    ids=["none", "empty", "version", "repository", "more"],
)
def test_a_stale_lock(project, lock):
    project.declare([dependency()], lock=lock)
    refused(project.run(), "Chart.lock")


@pytest.mark.parametrize("key", ["dependencieſ", "Dependencies", "apiVersion", "annotations"])
def test_a_key_of_the_lock_that_helm_may_read(project, key):
    lock = yaml.safe_load((project.chart / "Chart.lock").read_text())
    lock[key] = [dependency(repository="https://x.invalid")]
    (project.chart / "Chart.lock").write_text(yaml.safe_dump(lock, allow_unicode=True))
    refused(project.run(), "Chart.lock", "keys")


@pytest.mark.parametrize("key", ["digest", "generated", "dependencies"])
def test_a_lock_without_a_key_of_helm_s(project, key):
    lock = yaml.safe_load((project.chart / "Chart.lock").read_text())
    del lock[key]
    (project.chart / "Chart.lock").write_text(yaml.safe_dump(lock))
    refused(project.run(), "Chart.lock", "keys")


@pytest.mark.parametrize("key", ["Repository", "alias"])
def test_a_key_of_a_locked_dependency_that_is_not_one_of_three(project, key):
    project.declare([dependency()], lock=[dependency(**{key: "x"})])
    refused(project.run(), "Chart.lock")


def test_a_dependency_named_twice(project):
    project.declare([dependency(), dependency(version="0.2.0")])
    refused(project.run(), "app-lib", "named twice")


def test_a_package_that_is_too_big_is_not_read(project):
    data = project.data + b"x" * (5 * 1024 * 1024)
    project.vendor(data)
    project.publish(data)
    refused(project.run(), "app-lib", "too big")
    assert project.calls() == ""


def test_a_manifest_that_is_no_helm_chart(project):
    path = project.registry / "acme_charts_app-lib_0.1.0.json"
    manifest = json.loads(path.read_text())
    manifest["config"]["mediaType"] = "application/vnd.oci.image.config.v1+json"
    path.write_text(json.dumps(manifest))
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    project.signatures[0]["image"] = f"ghcr.io/acme/charts/app-lib@sha256:{digest}"
    (project.registry / "signatures").write_text(json.dumps(project.signatures))
    refused(project.run(), "app-lib", "one chart")


def test_a_missing_package(project):
    (project.chart / "charts/app-lib-0.1.0.tgz").unlink()
    refused(project.run(), "app-lib-0.1.0.tgz")


def test_an_unpacked_folder(project):
    folder = project.chart / "charts/app-lib"
    folder.mkdir()
    (folder / "Chart.yaml").write_text("apiVersion: v2\nname: app-lib\nversion: 0.1.0\n")
    refused(project.run(), "charts/app-lib")
    (project.chart / "charts/app-lib-0.1.0.tgz").unlink()
    refused(project.run(), "charts/app-lib")


@pytest.mark.parametrize(
    "file",
    ["app-lib-0.0.9.tgz", "other-1.0.0.tgz", "notes.txt", ".hidden", "app-lib-0.1.0.tgz.prov"],
)
def test_a_file_that_nobody_declared(project, file):
    project.vendor(project.data, file)
    refused(project.run(), file)


def test_a_dependency_nobody_named(project):
    project.declare([dependency(), dependency("other")])
    project.vendor(package("other"), "other-0.1.0.tgz")
    refused(project.run(), "other", "chart.libraries")


def test_a_package_without_any_declaration(project):
    project.declare(None, lock=None)
    refused(project.run(), "app-lib-0.1.0.tgz")


def test_a_link(project):
    archive = project.chart / "charts/app-lib-0.1.0.tgz"
    archive.rename(project.root / "kept.tgz")
    archive.symlink_to("../../../kept.tgz")
    refused(project.run(), "app-lib-0.1.0.tgz")
    shutil.rmtree(project.chart / "charts")
    (project.root / "elsewhere").mkdir()
    (project.chart / "charts").symlink_to("../../elsewhere")
    refused(project.run(), "charts/app/charts")


@pytest.mark.parametrize(
    "data",
    [
        package(inner="name: app-lib\nversion: 0.0.9\n"),
        package(inner="name: other\nversion: 0.1.0\n"),
        package(inner="name: app-lib\nversion: 0.1.0\nName: other\n"),
        package(members=[("other/Chart.yaml", "name: app-lib\nversion: 0.1.0\n")]),
        package(members=[("app-lib/values.yaml", "a: 1\n")]),
        package(members=[("app-lib/Chart.yaml", "name: app-lib\nversion: 0.1.0\n")] * 2),
        *(
            package(
                members=[("app-lib/Chart.yaml", "name: app-lib\nversion: 0.1.0\n"), (path, text)]
            )
            for path, text in (
                ("app-lib/link", None),
                ("/etc/x", "x"),
                ("app-lib/../x", "x"),
                ("app-lib\\x", "x"),
                ("beside", "x"),
                ("app-lib/big", "x" * (21 * 1024 * 1024)),
            )
        ),
        b"no archive",
    ],
    ids="version name twin-key folder no-chart-yaml twice link absolute dots backslash beside big "
    "garbage".split(),
)
def test_a_package_that_is_not_what_the_dependency_says(project, data):
    project.vendor(data)
    project.publish(data)
    refused(project.run(), "app-lib")


def test_every_chart_of_the_project_is_checked(project):
    other = project.root / "deploy/extra"
    other.mkdir(parents=True)
    (other / "Chart.yaml").write_text("apiVersion: v2\nname: extra\nversion: 1.0.0\n")
    (other / "charts").mkdir()
    (other / "charts/x.tgz").write_bytes(b"x")
    refused(project.run(CHART_DIRECTORY="charts/app"), "deploy/extra")


# ------------------------------------------------------------- the guard


def state(project) -> dict:
    return {"CHART_STATE": str(project.tmp / "state.json")}


def test_the_guard_passes_what_is_as_it_was_checked(project):
    passed(project.run(**state(project)))
    calls = project.calls()
    (project.chart / "values.yaml").write_text("a: 1\n")
    (project.root / "copy").mkdir()
    (project.root / "copy/Chart.yaml").write_text("name: made-by-a-test\n")
    done = project.run("guard", **state(project))
    passed(done)
    assert project.calls() == calls


@pytest.mark.parametrize(
    ("file", "how"),
    [
        ("charts/app-lib-0.1.0.tgz", "change"),
        ("charts/app-lib-0.1.0.tgz", "remove"),
        ("charts/app-lib-0.1.0.tgz", "link"),
        ("charts/other-1.0.0.tgz", "add"),
        ("charts/app-lib/Chart.yaml", "add"),
        ("Chart.yaml", "change"),
        ("Chart.lock", "change"),
        ("Chart.lock", "remove"),
    ],
)
def test_the_guard_refuses_a_difference(project, file, how):
    passed(project.run(**state(project)))
    path = project.chart / file
    if how in ("remove", "link"):
        data = path.read_bytes()
        path.unlink()
    if how == "link":
        (project.root / "kept").write_bytes(data)
        path.symlink_to(project.root / "kept")
    elif how != "remove":
        path.parent.mkdir(exist_ok=True)
        path.write_bytes((path.read_bytes() if how == "change" else b"") + b"\n")
    refused(project.run("guard", **state(project)), "charts/app", "since the check")


def test_the_guard_without_the_check_s_sums_is_red(project):
    refused(project.run("guard", **state(project)), "state.json")
    refused(project.run("guard"), "CHART_STATE")
    refused(project.run(CHART_STATE=str(project.root / "state.json")), "outside")


# ------------------------------------------------------------- the base tree of iac-scan


def test_in_the_base_tree_a_refused_chart_no_longer_renders(project):
    other = project.root / "deploy/extra"
    other.mkdir(parents=True)
    good = "apiVersion: v2\nname: extra\nversion: 1.0.0\n"
    (other / "Chart.yaml").write_text(good)
    project.vendor(project.data + b"x")
    done = project.run("base")
    passed(done)
    assert "::warning" in done.stdout and "charts/app" in done.stdout
    assert "apiVersion" not in (project.chart / "Chart.yaml").read_text()
    assert (other / "Chart.yaml").read_text() == good


def test_in_the_base_tree_a_linked_chart_yaml_is_replaced_and_not_written_through(project):
    real = project.root / "real.yaml"
    (project.chart / "Chart.yaml").rename(real)
    text = real.read_text()
    (project.chart / "Chart.yaml").symlink_to(real)
    passed(project.run("base"))
    assert not (project.chart / "Chart.yaml").is_symlink() and real.read_text() == text


def test_the_base_tree_that_cannot_be_walked_is_red(project):
    (project.root / "linked").symlink_to("charts/app")
    refused(project.run("base"), "link")


# ------------------------------------------------------------- where it runs

WORKFLOWS = ROOT / ".github" / "workflows"
ACTIONS = ROOT / ".github" / "actions"
USE = "$/.github/actions/check-chart-libraries"


def action_steps(name):
    return yaml.safe_load((ACTIONS / name / "action.yml").read_text())["runs"]["steps"]


@pytest.mark.parametrize("name", ["check-chart", "package-chart"])
def test_the_chart_gate_and_the_release_check_first(name):
    first = action_steps(name)[0]
    assert first["uses"] == USE
    assert first["with"] == {"chart-directory": "${{ inputs.chart-directory }}"}


@pytest.mark.parametrize(
    ("workflow", "job"),
    [
        ("reusable-security.yml", "chart-libraries"),
        ("reusable-security.yml", "iac-scan"),
        ("reusable-security.yml", "kubescape"),
        ("reusable-kind.yml", "kind"),
    ],
)
def test_every_other_job_that_renders_the_chart_checks_after_its_checkout(workflow, job):
    steps = yaml.safe_load((WORKFLOWS / workflow).read_text())["jobs"][job]["steps"]
    assert steps[0]["uses"].startswith("actions/checkout@")
    assert steps[0]["with"]["fetch-depth"] == 0
    assert steps[1] == {"uses": USE}


def test_the_gate_of_its_own_runs_the_check_alone_on_the_whole_history():
    """Nothing can skip it or make it advisory, and no step of the project runs before the check."""
    workflow = yaml.safe_load((WORKFLOWS / "reusable-security.yml").read_text())
    job = workflow["jobs"]["chart-libraries"]
    assert job["name"] == "Chart libraries (signatures)"
    assert "if" not in job and "needs" not in job
    assert "continue-on-error" not in job and "outputs" not in job
    checkout, check = job["steps"]
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 0}
    assert check == {"uses": USE}
    for path in WORKFLOWS.glob("*.yml"):
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        for event in ("workflow_call", "workflow_dispatch"):
            called = workflow["on"].get(event) if isinstance(workflow["on"], dict) else None
            inputs = (called or {}).get("inputs", {})
            assert not [n for n in inputs if "chart-libraries" in n], path.name
    ci = yaml.safe_load((WORKFLOWS / "reusable-ci.yml").read_text())["jobs"]["security"]
    assert not [n for n in ci["with"] if "chart-libraries" in n]


def test_the_action_takes_the_base_from_github_and_no_token():
    steps = action_steps("check-chart-libraries")
    (run, guard) = [s for s in steps if "chart_libraries" in s["run"]]
    assert [s["if"] for s in steps] == ["inputs.guard != 'true'"] * 2 + ["inputs.guard == 'true'"]
    assert guard["run"].strip().endswith('chart_libraries.py" guard')
    assert guard["env"] == {
        "OWN": "${{ github.action_path }}/../../..",
        "CHART_STATE": "${{ runner.temp }}/chart-libraries.json",
    }
    assert run["env"] == {
        "OWN": "${{ github.action_path }}/../../..",
        "CHART_DIRECTORY": "${{ inputs.chart-directory }}",
        "EVENT_NAME": "${{ github.event_name }}",
        "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
        "BASE_REF": "${{ github.event.pull_request.base.ref }}",
        "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
        "CHART_STATE": "${{ runner.temp }}/chart-libraries.json",
    }
    assert "token" not in (ACTIONS / "check-chart-libraries/action.yml").read_text().lower()


GUARD = {"uses": USE, "with": {"guard": "true"}}


def test_the_chart_gate_and_the_release_guard_at_the_end():
    guard = {**GUARD}
    assert action_steps("check-chart")[-1] == guard
    package = action_steps("package-chart")
    assert package[-2] == guard and package[-1]["uses"].startswith("actions/upload-artifact@")


@pytest.mark.parametrize(
    ("workflow", "job", "after"),
    [
        ("reusable-security.yml", "iac-scan", "$/.github/actions/scan-iac"),
        ("reusable-security.yml", "kubescape", "$/.github/actions/scan-k8s"),
        ("reusable-kind.yml", "kind", "$/.github/actions/end-kind-cluster"),
    ],
)
def test_the_other_jobs_guard_after_their_use_of_the_chart(workflow, job, after):
    steps = yaml.safe_load((WORKFLOWS / workflow).read_text())["jobs"][job]["steps"]
    at = steps.index(GUARD)
    assert steps[at - 1]["uses"] == after
    assert [s.get("id") for s in steps[at + 1 :]] == ["result"]


def test_ct_never_builds_dependencies():
    """A download after the check would replace the checked package; ct builds by default."""
    found = []
    for path in [
        *ACTIONS.glob("*/action.yml"),
        *WORKFLOWS.glob("*.yml"),
        *ROOT.glob("scripts/**/*"),
    ]:
        if path.is_file() and path.suffix in (".yml", ".sh", ".py"):
            lines = path.read_text().splitlines()
            found += [li for li in lines if re.search(r"\bct (lint|install|lint-and-install) ", li)]
    assert len(found) == 1 and " --skip-helm-dependencies " in found[0], found
