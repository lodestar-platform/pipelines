"""scripts/chart_settings.py: what the chart gate checks, from project.yaml and the chart."""

import hashlib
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
SCRIPT = ROOT / "scripts" / "chart_settings.py"
MINIMAL = ROOT / "tests" / "scripts" / "fixtures" / "chart-gate" / "pass-minimal"
ACTION = ROOT / ".github" / "actions" / "check-chart" / "action.yml"

# What the template adds to its project.yaml.
DECLARED = {
    "resource_floor": 27,
    "bootstrap_script": "scripts/k8s-bootstrap.sh",
    "rules": ["prometheus-operator", "gmp"],
    "render_modes": ["gateway", "ingress", "tunnel"],
    "optional_objects": True,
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
    "charts/app/values.yaml": (
        "monitoring: {flavour: a, prometheusRule: false, serviceMonitor: false}\n"
        "waf: {enabled: false}\ncloudSqlProxy: {enabled: false}\n"
    ),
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
        "floor-notice": "true",
        "bootstrap": "",
        "rules": "",
        "switches": "false",
        "optional": "false",
        "gmp": "",
        "crds": "false",
        "secretstores": "",
        "cloudflared": "",
        "ci-tests": "false",
        "ct": "default",
        "every-values": "false",
        "library": "false",
    }


BOTH = "rules: [prometheus-operator, gmp]"
UNDECLARED = {
    "bootstrap_script": ("scripts/k8s-bootstrap.sh", "x\n", "bootstrap_script: scripts/"),
    "rules": ("charts/app/tests/rules/a.test.yaml", "x\n", BOTH),
    "flavour rules": ("charts/app/tests/rules/gmp/a.test.yaml", "x\n", "rules: [gmp]"),
    "another folder": ("charts/app/tests/rules/old/a.test.yaml", "x\n", "no run reads"),
    "rules at the top": ("tests/rules/a.test.yaml", "x\n", "charts/app/tests/rules only"),
    "rule template": (
        "charts/app/templates/r.yaml",
        "{{- if .Values.on }}\nkind: PrometheusRule\n{{- end }}\n",
        "rules: [prometheus-operator]",
    ),
    "render_modes": ("charts/app/ci/edge-values.yaml", "x\n", "render_modes: [edge]"),
    "mode form": ("charts/app/ci/Edge_1-values.yaml", "x\n", "ci/<mode>-values.yaml"),
    "mode suffix": ("charts/app/ci/edge-values.yml", "x\n", "ci/<mode>-values.yaml"),
    "values dash": ("charts/app/values-prod.yaml", "x\n", "values.<env>.yaml"),
    "values yml": ("charts/app/values.prod.yml", "x\n", "values.<env>.yaml"),
    "values dash yml": ("charts/app/values-prod.yml", "x\n", "values.<env>.yaml"),
    "optional values": (
        "charts/app/values.yaml",
        "waf: {enabled: false}\ncloudSqlProxy: {enabled: false}\n",
        "optional_objects",
    ),
    "flow form": (
        "charts/app/templates/r.yaml",
        "items:\n  - {apiVersion: v1, kind: Rules}\n",
        "rules: [gmp]",
    ),
    "crd sources": ("charts/app/ci/crds/sources.tsv", "x\n", "crd_sources: true"),
    "crd schemas": ("charts/app/ci/crds/g/w_v1.json", "{}\n", "crd_sources: true"),
    "crd file": ("charts/app/ci/crds", "x\n", "crd_sources: true"),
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


@pytest.mark.parametrize("packed", [False, True])
def test_a_rule_only_in_a_subchart_is_a_warning(repo, tmp_path, packed, capfd):
    commit(repo, {"project.yaml": project_yaml(), "charts/app/Chart.yaml": "a\n"})
    (tmp_path / "r.yaml").write_text('- kind: "ClusterRules"\n')
    below = repo / "charts/app/charts"
    if packed:
        below.mkdir()
        with tarfile.open(below / "db-1.tgz", "w:gz") as archive:
            archive.add(tmp_path / "r.yaml", "db/templates/r.yaml")
    else:
        (below / "db/templates").mkdir(parents=True)
        shutil.copy(tmp_path / "r.yaml", below / "db/templates/r.yaml")
    assert settings(repo, tmp_path)["rules"] == ""
    said = (tmp_path / "summary").read_text()
    assert "a ClusterRules in charts/app/charts/db" in said and "needs gmp" in said


def test_one_optional_value_alone_asks_for_no_line(repo, tmp_path):
    files = {"project.yaml": project_yaml(), "charts/app/Chart.yaml": "a\n"}
    commit(repo, {**files, "charts/app/values.yaml": "cloudSqlProxy: {enabled: false}\n"})
    assert settings(repo, tmp_path)["optional"] == "false"


@pytest.mark.parametrize(
    "monitoring",
    [
        "{prometheusRule: {enabled: true}, serviceMonitor: false, flavour: a}",
        "{prometheusRule: true, serviceMonitor: true}",
        "{}",
    ],
)
def test_another_chart_s_monitoring_values_get_no_switch(repo, tmp_path, monitoring):
    files = {"project.yaml": project_yaml(), "charts/app/Chart.yaml": "a\n"}
    commit(repo, {**files, "charts/app/values.yaml": f"monitoring: {monitoring}\n"})
    assert settings(repo, tmp_path)["switches"] == "false"


def test_a_bootstrap_at_the_usual_place_is_named_beside_another(repo, tmp_path):
    files = template({**DECLARED, "bootstrap_script": "tools/boot.sh"})
    commit(repo, {**files, "tools/boot.sh": "x\n"})
    assert "scripts/k8s-bootstrap.sh is there" in settings(repo, tmp_path, code=2)


MISSING = {
    "bootstrap_script": ("scripts/k8s-bootstrap.sh", "bootstrap_script is declared"),
    "rules": ("charts/app/tests/rules/alerts.test.yaml", "rules is declared"),
    "render_modes": ("charts/app/ci/tunnel-values.yaml", "render_modes is declared"),
    "optional_objects": ("charts/app/ci/gateway-values.yaml", "optional_objects is declared"),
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
        {"rules": True},
        {"rules": ["prometheus"]},
        {"optional_objects": "yes"},
        {"render_modes": "a"},
        {"render_modes": ["A"]},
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


# For each part that can leave a project: its files, and the block without its line.
def without(*keys, **changed) -> dict:
    return {**{k: v for k, v in DECLARED.items() if k not in keys}, **changed}


REMOVED = {
    "bootstrap_script": (
        ["scripts/k8s-bootstrap.sh"],
        without("bootstrap_script", "gmp_environment"),
    ),
    "rules": (
        ["charts/app/tests/rules/alerts.test.yaml"],
        without("rules", "gmp_environment"),
    ),
    "rules: gmp": ([], without("gmp_environment", rules=["prometheus-operator"])),
    "render_modes: tunnel": (
        ["charts/app/ci/tunnel-values.yaml"],
        without(render_modes=["gateway", "ingress"]),
    ),
    "optional_objects": (["charts/app/values.yaml"], without("optional_objects")),
    "crd_sources": (
        ["charts/app/ci/crds/sources.tsv", "charts/app/ci/crds/g.example/w_v1.json"],
        without("crd_sources"),
    ),
    "secretstore_dir": (
        ["deploy/external-secrets/secretstore-openbao.yaml"],
        without("secretstore_dir"),
    ),
    "cloudflared_dir": (["deploy/cloudflared/deployment.yaml"], without("cloudflared_dir")),
    "ci_tests": (["charts/app/tests/workloads_test.yaml", "Makefile"], without("ci_tests")),
}


@pytest.mark.parametrize("part", list(REMOVED))
def test_a_part_leaves_with_its_line_and_its_files(repo, tmp_path, part, capfd):
    names, chart = REMOVED[part]
    after = {"project.yaml": project_yaml(chart), **dict.fromkeys(names)}
    pull_request(repo, tmp_path, template(), after)
    said = (tmp_path / "summary").read_text()
    assert f"no more checks for the chart's {part}" in said
    assert settings(repo, tmp_path)  # the push after it


@pytest.mark.parametrize("part", [p for p, (names, _) in REMOVED.items() if names])
def test_a_line_that_leaves_without_its_files_is_refused(repo, tmp_path, part):
    after = {"project.yaml": project_yaml(REMOVED[part][1])}
    assert pull_request(repo, tmp_path, template(), after, code=2)


# Files that the gate never read stay in the folders, as in the template.
BESIDE = {
    "deploy/external-secrets/external-secrets-values.yaml": "a: 1\n",
    "deploy/external-secrets/README.md": "x\n",
    "deploy/cloudflared/README.md": "x\n",
}


@pytest.mark.parametrize("key", ["secretstore_dir", "cloudflared_dir"])
def test_a_folder_s_part_leaves_while_other_files_stay(repo, tmp_path, key):
    names, chart = REMOVED[key]
    after = {"project.yaml": project_yaml(chart), **dict.fromkeys(names)}
    pull_request(repo, tmp_path, {**template(), **BESIDE}, after)
    assert f"no more checks for the chart's {key}" in (tmp_path / "summary").read_text()
    assert settings(repo, tmp_path)


@pytest.mark.parametrize(
    ("chart", "warning"),
    [
        (without(resource_floor=3), "chart.resource_floor: 27 is now 3"),
        (without("resource_floor"), "chart.resource_floor: 27 is now not set"),
        (without(gmp_environment="qa"), "chart.gmp_environment: prod is now qa"),
        (without("gmp_environment"), "chart.gmp_environment: prod is now not set"),
    ],
)
def test_a_weaker_setting_is_named(repo, tmp_path, chart, warning):
    pull_request(repo, tmp_path, template(), {"project.yaml": project_yaml(chart)})
    assert warning in (tmp_path / "summary").read_text()


def test_a_moved_path_is_named(repo, tmp_path):
    after = {
        "project.yaml": project_yaml(without(cloudflared_dir="ops/tunnel")),
        "deploy/cloudflared/deployment.yaml": None,
        "ops/tunnel/a.yaml": "x\n",
    }
    pull_request(repo, tmp_path, template(), after)
    said = (tmp_path / "summary").read_text()
    assert "chart.cloudflared_dir: deploy/cloudflared is now ops/tunnel" in said


def test_a_pull_request_cannot_lower_the_floor_and_the_first_step_is_green_on_main(repo, tmp_path):
    lower = {"project.yaml": project_yaml(without("resource_floor"))}
    assert pull_request(repo, tmp_path, template(), lower)["floor"] == "27"
    assert settings(repo, tmp_path)["floor"] == "1"


@pytest.mark.parametrize("key", ["bootstrap_script", "secretstore_dir", "cloudflared_dir"])
def test_a_declared_path_cannot_move_away_from_a_file_that_stays(repo, tmp_path, key):
    old = {"bootstrap_script": "old/boot.sh", "secretstore_dir": "old", "cloudflared_dir": "old"}
    there = {"bootstrap_script": "old/boot.sh", "secretstore_dir": "old/secretstore-a.yaml"}
    name = there.get(key, "old/a.yaml")
    base = {**template({**DECLARED, key: old[key]}), name: "x\n"}
    base.pop({"bootstrap_script": "scripts/k8s-bootstrap.sh"}.get(key, ""), None)
    if key != "bootstrap_script":
        base = {k: v for k, v in base.items() if not k.startswith(DECLARED[key] + "/")}
    new = {n: t for n, t in template().items() if n.startswith(("scripts/", "deploy/"))}
    said = pull_request(
        repo, tmp_path, base, {**new, "project.yaml": project_yaml(DECLARED)}, code=2
    )
    assert f"chart.{key}: the base names {old[key]}" in said
    (repo / name).unlink()
    commit(repo, {})
    base_sha = git(repo, "rev-parse", "refs/remotes/origin/main")
    assert settings(repo, tmp_path, base=base_sha)


def test_environments_that_leave_are_named_and_not_all_of_them_may(repo, tmp_path):
    settings_of = pull_request(repo, tmp_path, template(), {"charts/app/values.qa.yaml": None})
    assert settings_of["gmp"] == "prod"
    assert "no more renders for values.qa.yaml" in (tmp_path / "summary").read_text()
    plain = {"project.yaml": project_yaml(), "charts/app/values.dev.yaml": "a\n"}
    plain["charts/app/Chart.yaml"] = "a\n"
    other = tmp_path / "other"
    other.mkdir()
    git(other, "init", "-q", "-b", "main")
    said = pull_request(other, tmp_path, plain, {"charts/app/values.dev.yaml": None}, code=2)
    assert "none is left" in said


def test_a_pull_request_renders_both_gmp_environments(repo, tmp_path):
    low = {**DECLARED, "resource_floor": 2, "gmp_environment": "qa"}
    found = pull_request(repo, tmp_path, template(low), {"project.yaml": project_yaml(DECLARED)})
    assert (found["floor"], found["gmp"]) == ("27", "prod qa")


def test_the_project_s_ct_configuration_cannot_leave(repo, tmp_path):
    said = pull_request(repo, tmp_path, template(), {".github/ct.yaml": None}, code=2)
    assert "on the base and not here" in said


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


def applies(condition: str, outputs: dict[str, str]) -> bool:
    name, operator, value = re.fullmatch(
        r"steps\.settings\.outputs\.([a-z-]+) (==|!=) '([^']*)'", condition
    ).groups()
    return (outputs[name] == value) is (operator == "==")


# The one condition on an input: the second Helm is installed for a repository of charts alone.
SEVERAL = "inputs.charts-folder != ''"


def test_every_step_of_the_gate_runs_for_the_template(repo, tmp_path):
    commit(repo, template())
    found = settings(repo, tmp_path)
    conditions = [s["if"] for s in steps() if "if" in s and s["if"] != SEVERAL]
    wanted = {f"steps.settings.outputs.{k} == 'true'" for k in ("crds", "ci-tests")}
    wanted |= {"steps.settings.outputs.rules != ''", "steps.settings.outputs.ct == 'project'"}
    wanted.add("steps.settings.outputs.library != 'true'")  # the render and kubeconform
    assert set(conditions) == wanted and len(conditions) == 6
    assert all(applies(condition, found) for condition in conditions)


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


# --- The action's steps, walked in order ---------------------------------------------------------

# These download from the network. Every other command of the action runs.
INSTALLS = [
    "Install the pinned chart tools and the schema sources",
    "Install PyYAML, yamllint and yamale",
]
RULE = "spec:\n  groups:\n    - name: g\n      rules:\n        - {alert: A, expr: up == 0}\n"
CRDS = {
    "PrometheusRule": "monitoring.coreos.com",
    "Rules": "monitoring.googleapis.com",
    "Gadget": "example.test",
}


def custom(kind: str, spec: str = "spec: {}\n") -> str:
    return f"apiVersion: {CRDS[kind]}/v1\nkind: {kind}\nmetadata: {{name: x}}\n{spec}"


def config(name: str) -> str:
    return f"apiVersion: v1\nkind: ConfigMap\nmetadata: {{name: {name}}}\n"


RULE_TEST = "rule_files: [rules.yaml]\ntests: []\n"
ENV = {"charts/app/values.dev.yaml": "a: 1\n"}
CT_DEFAULT = ROOT / "policy" / "ct"
# part -> (its line, its files, the kinds whose schemas it needs)
PARTS = {
    "none": ({}, {}, []),
    "resource_floor": ({"resource_floor": 1}, {}, []),
    "bootstrap_script": (
        {"bootstrap_script": "scripts/k8s-bootstrap.sh"},
        {"scripts/k8s-bootstrap.sh": f"#!/bin/sh\ncat <<'E'\n{config('boot')}E\n", **ENV},
        [],
    ),
    "prometheus-operator": (
        {"rules": ["prometheus-operator"]},
        {
            "charts/app/templates/po.yaml": custom("PrometheusRule", RULE),
            "charts/app/tests/rules/a.test.yaml": RULE_TEST,
        },
        ["PrometheusRule"],
    ),
    "gmp": (
        {"rules": ["gmp"]},
        {
            "charts/app/templates/gmp.yaml": custom("Rules", RULE),
            "charts/app/tests/rules/a.test.yaml": RULE_TEST,
        },
        ["Rules"],
    ),
    "render_modes": (
        {"render_modes": ["edge"]},
        {"charts/app/ci/edge-values.yaml": "a: 2\n", **ENV},
        [],
    ),
    "optional_objects": (
        {"optional_objects": True, "render_modes": ["gateway"]},
        {
            "charts/app/ci/gateway-values.yaml": "a: 2\n",
            "charts/app/values.yaml": "waf: {enabled: false}\n",
            **ENV,
        },
        [],
    ),
    "crd_sources": ({}, {"charts/app/templates/w.yaml": custom("Gadget")}, ["Gadget"]),
    "secretstore_dir": (
        {"secretstore_dir": "deploy/external-secrets"},
        {"deploy/external-secrets/secretstore-a.yaml": config("store")},
        [],
    ),
    "cloudflared_dir": (
        {"cloudflared_dir": "deploy/cloudflared"},
        {"deploy/cloudflared/a.yaml": config("tunnel")},
        [],
    ),
    "ci_tests": ({"ci_tests": True}, {"Makefile": "ci-chart-tests:\n\t@echo tested\n"}, []),
}


def synthetic(repo: Path, tmp_path: Path, names: list[str], **more) -> None:
    """A chart that renders, with these parts."""
    chart, kinds = {}, []
    files = {
        "charts/app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 0.1.0\n",
        "charts/app/values.yaml": "a: 1\n",
        "charts/app/templates/config.yaml": config("app"),
    }
    for name in names:
        line, own, needs = PARTS[name]
        for key, value in line.items():
            chart[key] = [*chart.get(key, []), *value] if isinstance(value, list) else value
        files.update(own)
        kinds += needs
    chart.update(more.pop("chart", {}))
    files.update(more.pop("files", {}))
    if kinds:
        chart["crd_sources"] = True
        documents = "---\n".join(
            "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n"
            f"spec:\n  group: {CRDS[kind]}\n  names: {{kind: {kind}}}\n  versions:\n"
            "    - name: v1\n      served: true\n      schema:\n        openAPIV3Schema:\n"
            "          type: object\n          x-kubernetes-preserve-unknown-fields: true\n"
            for kind in kinds
        )
        sha = hashlib.sha256(documents.encode()).hexdigest()
        cache = tmp_path / "crd-cache"
        cache.mkdir()
        (cache / sha).write_text(documents)
        files["charts/app/ci/crds/sources.tsv"] = (
            f"x\t1\thttps://example.invalid/x\t{sha}\t{','.join(kinds)}\n"
        )
    files["project.yaml"] = project_yaml(chart or None)
    commit(repo, files)
    if (repo / "scripts/k8s-bootstrap.sh").exists():
        (repo / "scripts/k8s-bootstrap.sh").chmod(0o755)
    if kinds:
        env = {**os.environ, "PROJECT_ROOT": str(repo), "CRD_CACHE": str(tmp_path / "crd-cache")}
        argv = [sys.executable, str(ROOT / "scripts/ci/kube_schemas.py"), "crds", "generate"]
        subprocess.run(argv, env=env, check=True, capture_output=True)
        commit(repo, {})


def executable(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def walk(repo: Path, tmp_path: Path) -> str:
    """Each step of the action as the runner runs it; what they printed."""
    runner = tmp_path / "runner"
    executable(runner / "pyyaml/bin/python", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    # Not installed here: they fail on a missing configuration or file, as the real ones do.
    lint = (
        f"#!{sys.executable}\nimport sys, pathlib, yaml\n"
        "for a in sys.argv[2:]:\n"
        "    if not a.startswith('-'):\n"
        "        list(yaml.safe_load_all(pathlib.Path(a).read_text()))\n"
    )
    executable(runner / "yamllint/bin/yamllint", lint)
    executable(runner / "yamale/bin/yamale", lint)
    context = {
        "github.action_path": str(ACTION.parent),
        "github.event_name": "push",
        "github.event.pull_request.base.sha": "",
        "github.event.pull_request.base.ref": "",
        "github.event.repository.default_branch": "main",
        "inputs.chart-directory": "charts/app",
        "inputs.charts-folder": "",
        "inputs.service-name": "",
    }
    outputs: dict[str, dict[str, str]] = {}
    said, skipped = "", []
    for step in steps():
        if "uses" in step:  # the libraries' check: tests/test_chart_libraries.py
            assert step["uses"] == "$/.github/actions/check-chart-libraries"
            continue
        if step.get("if") == SEVERAL:  # one chart here
            continue
        if "if" in step and not applies(step["if"], outputs["settings"]):
            continue
        if step["name"] in INSTALLS:
            skipped.append(step["name"])
            continue
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "RUNNER_TEMP": str(runner),
            "CRD_CACHE": str(tmp_path / "crd-cache"),
            "GITHUB_OUTPUT": str(tmp_path / "step-output"),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "step-summary"),
        }
        for name, value in step.get("env", {}).items():

            def of(found: re.Match) -> str:
                words = found[1].split(".")
                if words[0] == "steps":
                    return outputs[words[1]][words[3]]
                return context[found[1]]

            env[name] = re.sub(r"\$\{\{ *([^ }]+) *\}\}", of, value)
        (tmp_path / "step-output").write_text("")
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        assert done.returncode == 0, f"{step['name']}\n{done.stdout}{done.stderr}"
        said += f"== {step['name']}\n{done.stdout}"
        if "id" in step:
            lines = (tmp_path / "step-output").read_text().splitlines()
            outputs[step["id"]] = dict(line.split("=", 1) for line in lines)
    assert skipped == INSTALLS
    return said


real_tools = pytest.mark.skipif(not HELM.exists(), reason="the pinned tools are not installed")


@real_tools
def test_the_gate_passes_the_minimal_chart(repo, tmp_path):
    shutil.copytree(MINIMAL, repo, dirs_exist_ok=True)
    digest = f"image:\n  digest: sha256:{'0' * 64}\n"
    commit(repo, {"charts/app/ci/identity.yaml": digest})
    said = walk(repo, tmp_path)
    assert "All charts linted successfully" in said and "all 1 renders valid" in said
    assert "No resource floor" not in said


@real_tools
@pytest.mark.parametrize("part", list(PARTS))
def test_the_gate_passes_a_chart_with_one_part(repo, tmp_path, part):
    synthetic(repo, tmp_path, [part])
    said = walk(repo, tmp_path)
    assert "renders valid" in said
    if part in ("prometheus-operator", "gmp"):
        assert f"the rules of {part} pass" in said
        assert "ok   default values" in said
    if part == "ci_tests":
        assert "tested" in said


@real_tools
def test_the_gate_passes_the_template_s_declaration(repo, tmp_path):
    every = [name for name in PARTS if name not in ("none", "resource_floor")]
    ct = {
        ".github/ct.yaml": (
            "lint-conf: .github/l.yaml\nchart-yaml-schema: .github/s.yaml\n"
            "validate-maintainers: false\n"
        ),
        ".github/l.yaml": (CT_DEFAULT / "lintconf.yaml").read_text(),
        ".github/s.yaml": (CT_DEFAULT / "chart-schema.yaml").read_text(),
    }
    values = {
        "charts/app/values.yaml": TEMPLATE["charts/app/values.yaml"],
        "charts/app/values.prod.yaml": "a: 1\n",
    }
    more = {"resource_floor": 3, "gmp_environment": "prod"}
    synthetic(repo, tmp_path, every, files={**ct, **values}, chart=more)
    said = walk(repo, tmp_path)
    for line in (
        "ok   dev gateway prometheus-operator",
        "ok   dev edge gmp",
        "ok   dev every optional object",
        "ok   dev cloud sql proxy",
        "ok   prod bootstrap with the gmp ClusterRules",
        "ok   manifest deploy/cloudflared/a.yaml",
        "the rules of both flavours pass",
    ):
        assert line in said, said


@real_tools
def test_a_large_chart_without_a_floor_is_told_to_set_one(repo, tmp_path):
    many = {f"charts/app/templates/c{n}.yaml": config(f"c{n}") for n in range(11)}
    synthetic(repo, tmp_path, ["none"], files=many)
    assert "resource_floor: 12" in walk(repo, tmp_path)


@real_tools
@pytest.mark.parametrize(
    ("named", "kind"), [("gmp", "PrometheusRule"), ("prometheus-operator", "Rules")]
)
def test_a_rule_object_of_another_flavour_is_red(repo, tmp_path, named, kind):
    # Written by a template the text search cannot read.
    hidden = custom(kind, RULE).replace(f"kind: {kind}", f'kind: {{{{ "{kind}" }}}}')
    synthetic(repo, tmp_path, [named], files={"charts/app/templates/hidden.yaml": hidden})
    with pytest.raises(AssertionError, match="does not name"):
        walk(repo, tmp_path)


@real_tools
def test_a_chart_with_its_own_monitoring_values_passes(repo, tmp_path):
    gated = (
        "{{- if .Values.monitoring.prometheusRule.enabled }}\n"
        + custom("PrometheusRule", RULE)
        + "{{- end }}\n"
    )
    files = {
        "charts/app/values.yaml": "monitoring: {prometheusRule: {enabled: true}}\n",
        "charts/app/templates/po.yaml": gated,
    }
    synthetic(repo, tmp_path, ["prometheus-operator"], files=files)
    assert "the rules of prometheus-operator pass" in walk(repo, tmp_path)


@real_tools
def test_a_subchart_s_rendered_rule_of_another_flavour_is_red(repo, tmp_path):
    files = {
        "charts/app/Chart.yaml": (
            "apiVersion: v2\nname: app\nversion: 0.1.0\n"
            "dependencies:\n  - {name: db, version: 0.1.0}\n"
        ),
        "charts/app/charts/db/Chart.yaml": "apiVersion: v2\nname: db\nversion: 0.1.0\n",
        "charts/app/charts/db/templates/r.yaml": custom("Rules", RULE),
    }
    synthetic(repo, tmp_path, ["prometheus-operator"], files=files)
    with pytest.raises(AssertionError, match="does not name"):
        walk(repo, tmp_path)
