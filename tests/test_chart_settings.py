"""scripts/chart_settings.py: what the chart gate checks, from project.yaml and the chart."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from test_plan_run import commit, git

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "chart_settings.py"
MINIMAL = ROOT / "tests" / "scripts" / "fixtures" / "minimal-chart"
ACTION = ROOT / ".github" / "actions" / "check-chart" / "action.yml"

# What the template adds to its project.yaml.
DECLARED = {
    "resource_floor": 27,
    "bootstrap_script": "scripts/k8s-bootstrap.sh",
    "rules": True,
    "render_modes": ["gateway", "ingress", "tunnel"],
    "gmp_environment": "prod",
    "crd_sources": True,
    "secretstore_dir": "deploy/external-secrets",
    "cloudflared_dir": "deploy/cloudflared",
    "ci_tests": True,
}
ENVIRONMENTS = ("dev", "local", "preview", "prod", "qa")
# The template's layout.
TEMPLATE = {
    "charts/app/Chart.yaml": "name: app\n",
    "charts/app/ci/identity.yaml": "a: 1\n",
    **{f"charts/app/values.{e}.yaml": "a: 1\n" for e in ENVIRONMENTS},
    **{f"charts/app/ci/{m}-values.yaml": "a: 1\n" for m in DECLARED["render_modes"]},
    "charts/app/ci/scan-iac.yaml": "a: 1\n",
    "charts/app/ci/crds/sources.tsv": "x\n",
    "charts/app/ci/crds/g.example/w_v1.json": "{}\n",
    "charts/app/tests/rules/alerts.test.yaml": "a: 1\n",
    "charts/app/tests/workloads_test.yaml": "a: 1\n",
    "scripts/k8s-bootstrap.sh": '#!/usr/bin/env bash\necho "kind: ConfigMap"\n',
    "deploy/external-secrets/secretstore-openbao.yaml": "kind: SecretStore\n",
    "deploy/cloudflared/deployment.yaml": "kind: Deployment\n",
    "Makefile": ".PHONY: ci-chart-tests\nci-chart-tests:\n\ttrue\n",
    ".github/ct.yaml": "lint-conf: a\n",
}


def project_yaml(chart=None) -> str:
    return yaml.safe_dump({"name": "svc", **({} if chart is None else {"chart": chart})})


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "repo"
    folder.mkdir()
    git(folder, "init", "-q", "-b", "main")
    return folder


def settings(repo, tmp_path, base="", ref="main", code=0):
    """The outputs of a run, or its messages when it refuses."""
    out, summary = tmp_path / "out", tmp_path / "summary"
    out.write_text("")
    env = {
        **os.environ,
        "EVENT_NAME": "pull_request" if base else "push",
        "BASE_SHA": base,
        "BASE_REF": ref,
        "DEFAULT_BRANCH": "main",
        "GITHUB_OUTPUT": str(out),
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    env.pop("CHART_DIRECTORY", None)
    done = subprocess.run(
        [sys.executable, str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True
    )
    assert done.returncode == code, done.stdout + done.stderr
    if code:
        assert out.read_text() == ""
        return done.stderr
    return dict(line.split("=", 1) for line in out.read_text().splitlines())


def pull_request(repo, tmp_path, base_files, head_files, **kwargs):
    base = commit(repo, base_files)
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    commit(repo, head_files)
    return settings(repo, tmp_path, base=base, **kwargs)


def template(chart=None, **more):
    return {"project.yaml": project_yaml(DECLARED if chart is None else chart), **TEMPLATE, **more}


def test_a_minimal_chart_needs_no_block(repo, tmp_path):
    shutil.copytree(MINIMAL, repo, dirs_exist_ok=True)
    commit(repo, {})
    assert settings(repo, tmp_path) == {
        "floor": "1",
        "bootstrap": "",
        "rules": "false",
        "gateway": "false",
        "gmp": "",
        "crds": "false",
        "secretstores": "",
        "cloudflared": "",
        "ci-tests": "false",
        "ct": "default",
    }


UNDECLARED = {
    "bootstrap_script": ("scripts/k8s-bootstrap.sh", "x\n", "bootstrap_script: scripts/"),
    "rules": ("charts/app/tests/rules/a.test.yaml", "x\n", "rules: true"),
    "flavour rules": ("charts/app/tests/rules/gmp/a.test.yaml", "x\n", "rules: true"),
    "rules at the top": ("tests/rules/a.test.yaml", "x\n", "charts/app/tests/rules only"),
    "render_modes": ("charts/app/ci/edge-values.yaml", "x\n", "render_modes: [edge]"),
    "crd sources": ("charts/app/ci/crds/sources.tsv", "x\n", "crd_sources: true"),
    "crd schemas": ("charts/app/ci/crds/g/w_v1.json", "{}\n", "crd_sources: true"),
    "secretstores": ("deploy/external-secrets/secretstore-a.yaml", "x\n", "secretstore_dir: "),
    "cloudflared": ("deploy/cloudflared/a.yaml", "x\n", "cloudflared_dir: "),
    "unit tests": ("charts/app/tests/a_test.yaml", "x\n", "ci_tests: true"),
    "make target": ("Makefile", "ci-chart-tests: tools\n\ttrue\n", "ci_tests: true"),
    "included target": ("make/chart.mk", "a ci-chart-tests:\n\ttrue\n", "ci_tests: true"),
}


@pytest.mark.parametrize("part", list(UNDECLARED))
def test_a_file_of_an_undeclared_part_is_refused_with_its_line(repo, tmp_path, part):
    name, text, line = UNDECLARED[part]
    files = {"project.yaml": project_yaml(), "charts/app/Chart.yaml": "a\n", name: text}
    commit(repo, files)
    assert line in settings(repo, tmp_path, code=2)


MISSING = {
    "bootstrap_script": ("scripts/k8s-bootstrap.sh", "bootstrap_script is declared"),
    "rules": ("charts/app/tests/rules/alerts.test.yaml", "rules is declared"),
    "render_modes": ("charts/app/ci/tunnel-values.yaml", "render_modes is declared"),
    "crd_sources": ("charts/app/ci/crds/sources.tsv", "crd_sources is declared"),
    "secretstore_dir": ("deploy/external-secrets/secretstore-openbao.yaml", "secretstore_dir is"),
    "cloudflared_dir": ("deploy/cloudflared/deployment.yaml", "cloudflared_dir is declared"),
}


@pytest.mark.parametrize("part", list(MISSING))
def test_a_declared_part_without_its_file_is_refused(repo, tmp_path, part):
    name, message = MISSING[part]
    files = template()
    del files[name]
    commit(repo, files)
    assert message in settings(repo, tmp_path, code=2)


@pytest.mark.parametrize(
    "chart",
    [
        [],
        {"floor": 1},
        {"resource_floor": 0},
        {"resource_floor": True},
        {"rules": "yes"},
        {"render_modes": "a"},
        {"bootstrap_script": "../x"},
        {"gmp_environment": "prod"},
    ],
)
def test_a_wrong_block_is_refused(repo, tmp_path, chart):
    commit(repo, {"project.yaml": project_yaml(chart), "charts/app/Chart.yaml": "a\n"})
    assert "chart" in settings(repo, tmp_path, code=2)


def test_an_environment_is_needed_for_the_modes(repo, tmp_path):
    files = {k: v for k, v in template().items() if "/values." not in k}
    commit(repo, files)
    assert "values.<env>.yaml" in settings(repo, tmp_path, code=2)


@pytest.mark.parametrize("head", [None, {}, {**DECLARED, "resource_floor": 1, "rules": False}])
def test_a_pull_request_cannot_lower_its_own_block(repo, tmp_path, head):
    after = {"project.yaml": project_yaml(head)}
    found = pull_request(repo, tmp_path, template(), after)
    assert found == {
        "floor": "27",
        "bootstrap": "scripts/k8s-bootstrap.sh",
        "rules": "true",
        "gateway": "true",
        "gmp": "prod",
        "crds": "true",
        "secretstores": "deploy/external-secrets",
        "cloudflared": "deploy/cloudflared",
        "ci-tests": "true",
        "ct": "project",
    }


def test_a_pull_request_may_raise_its_block(repo, tmp_path):
    low = {**DECLARED, "resource_floor": 2, "gmp_environment": "qa"}
    found = pull_request(repo, tmp_path, template(low), {"project.yaml": project_yaml(DECLARED)})
    assert (found["floor"], found["gmp"]) == ("27", "prod qa")


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("charts/app/ci/tunnel-values.yaml", "render_modes is declared"),
        ("charts/app/tests/rules/alerts.test.yaml", "rules is declared"),
        (".github/ct.yaml", "on the base and not here"),
    ],
)
def test_a_pull_request_cannot_remove_a_part_with_its_line(repo, tmp_path, name, message):
    after = {"project.yaml": project_yaml(), name: None}
    assert message in pull_request(repo, tmp_path, template(), after, code=2)


def test_towards_another_branch_the_default_branch_counts_too(repo, tmp_path):
    main = commit(repo, template())
    git(repo, "update-ref", "refs/remotes/origin/main", main)
    base = commit(repo, {"project.yaml": project_yaml({**DECLARED, "resource_floor": 1})})
    git(repo, "update-ref", "refs/remotes/origin/other", base)
    commit(repo, {"a": "1\n"})
    assert settings(repo, tmp_path, base=base, ref="other")["floor"] == "27"


def test_a_base_that_cannot_be_read_is_refused(repo, tmp_path):
    after = {"project.yaml": project_yaml(DECLARED)}
    said = pull_request(repo, tmp_path, template({"nope": 1}), after, code=2)
    assert "the base's project.yaml" in said


def steps() -> list[dict]:
    return yaml.safe_load(ACTION.read_text())["runs"]["steps"]


def test_every_step_of_the_gate_runs_for_the_template(repo, tmp_path):
    commit(repo, template())
    found = settings(repo, tmp_path)
    conditions = [s["if"] for s in steps() if "if" in s]
    wanted = {f"steps.settings.outputs.{k} == 'true'" for k in ("crds", "rules", "ci-tests")}
    assert set(conditions) == wanted and len(conditions) == 3
    assert all(found[k] == "true" for k in ("crds", "rules", "ci-tests"))


# The render's env variables of the action, and the output each takes.
RENDER = next(s for s in steps() if s.get("name", "").startswith("kubeconform"))["env"]


def renders(repo, tmp_path, outputs: dict[str, str] | None) -> tuple[list[str], list[str]]:
    """kubeconform.sh with stand-ins: the lines it says and the calls of helm."""
    own = tmp_path / "own"
    if not own.exists():
        for part in ("ci", "lib"):
            shutil.copytree(ROOT / "scripts" / part, own / "scripts" / part)
        (own / "scripts/ci/kube_schemas.py").write_text("#\n")
        spec = own / ".tools/opt/k8s-openapi-1.0.0/k8s-openapi"
        spec.parent.mkdir(parents=True)
        spec.write_text("abc")
        (own / "tools").mkdir()
        pin = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        (own / "tools/pins.tsv").write_text(f"k8s-openapi\t1.0.0\tany\thttps://x.invalid\t{pin}\n")
        stubs = {
            "helm": 'echo "$*" >>"$STUB_LOG"; for _ in $(seq 30); do echo "kind: A"; done',
            "kubeconform": 'f="${@: -1}"; ! grep -qE "unknownField|Widget" "$f"',
            "yq": "true",
            "python3": '[[ "$*" != *" core "* ]] || mkdir -p "${@: -1}"',
        }
        for name, body in stubs.items():
            path = own / ".tools/bin" / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(f"#!/usr/bin/env bash\n{body}\n")
            path.chmod(0o755)
    log = tmp_path / "helm.log"
    log.write_text("")
    env = {"PATH": "/usr/bin:/bin", "STUB_LOG": str(log), "TMPDIR": str(tmp_path)}
    env["DEPLOY_RELEASE"] = "svc"
    for name, value in RENDER.items():
        if outputs is not None and value.startswith("${{ steps.settings.outputs."):
            env[name] = outputs[value.split("outputs.")[1].split()[0]]
    done = subprocess.run(
        ["bash", str(own / "scripts/ci/kubeconform.sh")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout.splitlines(), log.read_text().splitlines()


def test_the_template_s_declaration_gives_the_renders_of_before(repo, tmp_path):
    commit(repo, template())
    (repo / "scripts/k8s-bootstrap.sh").chmod(0o755)
    before = renders(repo, tmp_path, None)
    after = renders(repo, tmp_path, settings(repo, tmp_path))
    assert after == before
    # The floor, 5 environments x (3 modes x 2 flavours + 3), 1 GMP bootstrap, 2 manifests, the end.
    assert len(after[0]) == 1 + 5 * 9 + 1 + 2 + 1


HELM = ROOT / ".tools" / "bin" / "helm"


@pytest.mark.skipif(not HELM.exists(), reason="the pinned tools are not installed")
def test_the_minimal_chart_passes_the_renders_with_the_real_tools(repo, tmp_path):
    shutil.copytree(MINIMAL, repo, dirs_exist_ok=True)
    env = {**os.environ, "PROJECT_ROOT": str(repo), "DEPLOY_RELEASE": "svc"}
    env.update(RENDER_FLOOR="1", CHART_RULES="false", CHART_TEMPLATE_RENDERS="false")
    env.update(BOOTSTRAP_SCRIPT="", BOOTSTRAP_GMP_ENV="", SECRETSTORE_DIR="", CLOUDFLARED_DIR="")

    def run(script):
        argv = ["bash", str(ROOT / "scripts/ci" / script)]
        return subprocess.run(argv, env=env, capture_output=True, text=True)

    # The chart asks for an image digest, so its default values alone do not render.
    refused = run("chart-values.sh")
    assert refused.returncode != 0 and "image.digest is required" in refused.stderr
    identity = repo / "charts/app/ci/identity.yaml"
    identity.parent.mkdir()
    identity.write_text(f"image:\n  digest: sha256:{'0' * 64}\n")
    for script in ("chart-values.sh", "kubeconform.sh"):
        done = run(script)
        assert done.returncode == 0, done.stdout + done.stderr
    assert "ok   default values" in done.stdout

    # A rule object in the render asks for `rules: true`, and a custom resource is named.
    extra = repo / "charts/app/templates/extra.yaml"
    for text, message in (
        ("apiVersion: monitoring.coreos.com/v1\nkind: 'PrometheusRule'\nmetadata: {name: r}\n",
         "add `rules: true`"),
        ("apiVersion: example.test/v1\nkind: Widget\nmetadata: {name: w}\n", "Widget"),
    ):  # fmt: skip
        extra.write_text(text)
        done = run("kubeconform.sh")
        assert done.returncode == 1 and message in done.stdout + done.stderr
