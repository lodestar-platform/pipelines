"""A repository that holds only Helm charts: the plan of its gates, and the chart gate on each."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from test_plan_run import commit, git, run

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import final_check  # noqa: E402

FIXTURE = ROOT / "tests" / "scripts" / "fixtures" / "chart-gate" / "pass-charts"
TOOLS = ROOT / ".tools" / "bin"
needs_tools = pytest.mark.skipif(
    not ((TOOLS / "helm").exists() and (TOOLS / "kubeconform").exists()), reason="make tools"
)


def files(root: Path = FIXTURE) -> dict[str, str]:
    return {str(p.relative_to(root)): p.read_text() for p in sorted(root.rglob("*")) if p.is_file()}


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "repo"
    folder.mkdir()
    git(folder, "init", "-q", "-b", "main")
    return folder


def planned(repo, tmp_path, event, base_files, head_files, **more):
    base = commit(repo, base_files)
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    commit(repo, head_files)
    more = {"CHARTS_FOLDER": "."} | more
    return run(repo, tmp_path, event, base=base if event == "pull_request" else "", **more)[0]


def off(plan):
    return {g: c["reason"] for g, c in plan["gates"].items() if c["mode"] == "off"}


# The gates a chart repository cannot have, each with its reason.
ABSENT = {
    "accessibility": "no-frontend",
    "api-compatibility": "no-backend",
    "container-hardening": "no-images",
    "dast": "no-backend",
    "integration-tests": "no-backend",
    "kind": "no-suites",
    "lighthouse": "no-frontend",
    "lint": "charts-only",
    "licences": "no-images",
    "sbom": "no-images",
    "signed-images": "no-images",
    "vulnerability": "no-images",
    "live-suite": "no-images",
    "migration-lint": "no-database",
    "sast": "no-code",
    "unit-tests": "charts-only",
}
RUN = {
    "secret-scan",
    "workflow-hardening",
    "chart-libraries",
    "pins",
    "shell-policy-tests",
    "chart",
    "iac-scan",
    "advisory-scanners",
    "docs",
}


@pytest.mark.parametrize("event", ["pull_request", "push"])
def test_the_table_of_a_repository_of_charts(repo, tmp_path, event):
    plan = planned(repo, tmp_path, event, files(), {"docs/tenant.md": "# more\n"})
    gates = plan["gates"]
    found = off(plan)
    assert {g: found.get(g) for g in ABSENT} == ABSENT
    assert RUN <= set(gates) - set(found)
    parts = plan["parts"]
    assert parts["chart"] == "run" and parts["docs"] == "run"
    assert {parts[p] for p in ("backend", "frontend", "frontend-astro", "images", "kind")} == {
        "absent"
    }


@pytest.mark.parametrize(
    "app",
    [
        {"src/a.py": "1\n"},
        {"Dockerfile": "FROM scratch\n"},
        {"frontend-nextjs/package.json": "{}\n"},
    ],
    ids=["backend", "images", "frontend"],
)
def test_a_project_with_an_app_cannot_drop_a_gate_with_charts_folder(repo, tmp_path, app):
    plan = planned(repo, tmp_path, "pull_request", files() | app, {})
    assert not {"kind", "lint", "unit-tests"} & set(off(plan))


@pytest.mark.parametrize("head", [{}, {"project.yaml": "name: x\n"}], ids=["kept", "removed"])
def test_cluster_suites_keep_the_cluster_tests_on(repo, tmp_path, head):
    base = files() | {"project.yaml": "name: x\nkind_suites: [{node: a}]\n"}
    plan = planned(repo, tmp_path, "pull_request", base, head)
    assert plan["parts"]["kind"] == "run" and "kind" not in off(plan)


def test_the_removal_of_an_app_stays_red(repo, tmp_path):
    base = files() | {"src/a.py": "1\n"}
    plan = planned(repo, tmp_path, "pull_request", base, {"src/a.py": None})
    assert not {"lint", "unit-tests", "kind", "sast"} & set(off(plan))


@pytest.mark.parametrize("path", ["Chart.yaml", "tests/x/Chart.yaml", "group/tenant/Chart.yaml"])
def test_a_chart_that_the_gate_would_not_check_is_refused(repo, tmp_path, path):
    commit(repo, files() | {path: "name: a\n"})
    done = run(repo, tmp_path, "push", code=2, CHARTS_FOLDER=".")
    assert path in done.stderr and "chart" in done.stderr


def test_one_of_chart_directory_and_charts_folder(repo, tmp_path):
    commit(repo, files())
    done = run(repo, tmp_path, "push", code=2, CHARTS_FOLDER=".", CHART_DIRECTORY="tenant")
    assert "not both" in done.stderr


def settings(repo, tmp_path, code=0, **env):
    """part_settings.py, as the chart workflow's first job runs it."""
    out = tmp_path / "settings"
    out.write_text("")
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts/part_settings.py")],
        cwd=repo,
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_OUTPUT": str(out),
            "CHART_DIRECTORY": "charts/app",
            **env,
        },
        capture_output=True,
        text=True,
    )
    assert done.returncode == code, done.stdout + done.stderr
    if code:
        assert out.read_text() == ""
        return done.stderr
    return json.loads(dict(li.split("=", 1) for li in out.read_text().splitlines())["charts"])


def test_every_folder_with_a_chart_gets_a_job_that_names_it(repo, tmp_path):
    commit(repo, files())
    assert settings(repo, tmp_path, CHARTS_FOLDER=".") == [
        {"directory": name, "name": f"Helm lint and template ({name})"}
        for name in ("app-lib", "secret-store", "tenant")
    ]


def test_one_chart_keeps_the_job_s_name(repo, tmp_path):
    commit(repo, {"charts/app/Chart.yaml": "name: a\n"})
    assert settings(repo, tmp_path) == [
        {"directory": "charts/app", "name": "Helm lint and template"}
    ]


@pytest.mark.parametrize("folder", [".", "charts", "nowhere"])
def test_a_folder_without_a_chart_is_red(repo, tmp_path, folder):
    commit(repo, {"charts/README.md": "x\n", "charts/a/b/Chart.yaml": "x\n"})
    assert "no chart" in settings(repo, tmp_path, 2, CHARTS_FOLDER=folder)


@pytest.mark.parametrize("name", ["two words", ".hidden"])
def test_a_chart_that_would_get_no_job_is_red(repo, tmp_path, name):
    commit(repo, {"a/Chart.yaml": "x\n", f"{name}/Chart.yaml": "x\n"})
    assert "rename" in settings(repo, tmp_path, 2, CHARTS_FOLDER=".")


@pytest.mark.parametrize("folder", ["../x", "/x", "a/../b"])
def test_a_charts_folder_outside_the_project_is_refused(repo, tmp_path, folder):
    assert "charts-folder" in settings(repo, tmp_path, 2, CHARTS_FOLDER=folder)


def chart_settings(repo, tmp_path, chart, code=0, base="", folder="."):
    out = tmp_path / "out"
    out.write_text("")
    env = {
        **os.environ,
        "CHART_DIRECTORY": chart,
        "CHARTS_FOLDER": folder,
        "EVENT_NAME": "pull_request" if base else "push",
        "BASE_SHA": base,
        "BASE_REF": "main",
        "DEFAULT_BRANCH": "main",
        "GITHUB_OUTPUT": str(out),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts/chart_settings.py")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    assert done.returncode == code, done.stdout + done.stderr
    if code:
        return done.stderr
    return dict(li.split("=", 1) for li in out.read_text().splitlines()) | {"said": done.stdout}


def test_each_chart_of_the_fixture_is_accepted(repo, tmp_path):
    commit(repo, files())
    library = chart_settings(repo, tmp_path, "app-lib")
    assert (library["library"], library["ci-tests"]) == ("true", "true")
    tenant = chart_settings(repo, tmp_path, "tenant")
    assert (tenant["library"], tenant["every-values"], tenant["bootstrap"]) == (
        "false",
        "true",
        "",
    )


def test_every_chart_of_the_fixture_has_a_values_file():
    """`ct lint` of the chart gate reads it, of a library too, and is red without it."""
    charts = [chart.parent for chart in FIXTURE.glob("*/Chart.yaml")]
    assert [c.name for c in charts if not (c / "values.yaml").is_file()] == []


RENDER_SWITCHES = "waf:\n  enabled: false\nedge:\n  gateway:\n    gke:\n      enabled: false\n"
ALERTS = "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\n"


@pytest.mark.parametrize(
    ("path", "text", "line"),
    [
        ("values.yaml", RENDER_SWITCHES, "optional_objects: true"),
        ("templates/alerts.yaml", ALERTS, "rules: [prometheus-operator]"),
    ],
)
def test_a_library_is_not_asked_for_a_key_that_several_charts_refuse(
    repo, tmp_path, path, text, line
):
    """The key is for renders, and a library has none; its own ci-chart-tests see these objects."""
    commit(repo, files() | {f"app-lib/{path}": text})
    assert chart_settings(repo, tmp_path, "app-lib")["library"] == "true"
    # A chart that is rendered still says that nothing would check them.
    commit(repo, files() | {f"tenant/{path}": text})
    assert line in chart_settings(repo, tmp_path, "tenant", code=2)


def test_a_library_without_a_test_is_red(repo, tmp_path):
    commit(repo, files() | {"project.yaml": "name: x\n", "Makefile": "all:\n\ttrue\n"})
    assert "library" in chart_settings(repo, tmp_path, "app-lib", code=2)
    assert chart_settings(repo, tmp_path, "tenant")["library"] == "false"


def test_the_template_s_files_need_no_line_among_several_charts(repo, tmp_path):
    extra = {"scripts/k8s-bootstrap.sh": "x\n", "deploy/cloudflared/a.yaml": "x\n"}
    commit(repo, files() | extra)
    assert chart_settings(repo, tmp_path, "tenant")["bootstrap"] == ""


@pytest.mark.parametrize(
    "key",
    [
        "bootstrap_script: a.sh",
        "rules: [gmp]",
        "render_modes: [a]",
        "optional_objects: true",
        "gmp_environment: prod",
    ],
)
def test_a_setting_of_the_one_chart_template_is_refused(repo, tmp_path, key):
    commit(repo, files() | {"project.yaml": f"name: x\nchart:\n  ci_tests: true\n  {key}\n"})
    assert "one chart" in chart_settings(repo, tmp_path, "tenant", code=2)


def test_crd_schemas_are_checked_in_the_chart_that_has_them(repo, tmp_path):
    lines = "name: x\nchart:\n  ci_tests: true\n  crd_sources: true\n"
    commit(repo, files() | {"project.yaml": lines, "secret-store/ci/crds/sources.tsv": "x\n"})
    assert chart_settings(repo, tmp_path, "secret-store")["crds"] == "true"
    assert chart_settings(repo, tmp_path, "tenant")["crds"] == "false"
    commit(repo, {"secret-store/ci/crds/sources.tsv": None})
    assert "crd_sources" in chart_settings(repo, tmp_path, "tenant", code=2)


def test_a_removed_chart_is_named(repo, tmp_path):
    base = commit(repo, files())
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    for path in (repo / "secret-store").rglob("*"):
        if path.is_file():
            path.unlink()
    commit(repo, {})
    said = chart_settings(repo, tmp_path, "tenant", base=base)["said"]
    assert "secret-store" in said


def render(repo, tmp_path, script, chart):
    env = {
        **os.environ,
        "CHART": chart,
        "CHART_EVERY_VALUES": "true",
        "CHART_RULE_FLAVOURS": "",
        "CHART_SWITCHES": "false",
        "CHART_TEMPLATE_RENDERS": "false",
        "CHART_CRDS": "false",
        "BOOTSTRAP_SCRIPT": "",
        "SECRETSTORE_DIR": "",
        "CLOUDFLARED_DIR": "",
        "RENDER_FLOOR": "1",
        "DEPLOY_RELEASE": "platform-charts",
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    return subprocess.run(
        ["bash", str(ROOT / "scripts/ci" / script)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )


@needs_tools
@pytest.mark.parametrize("script", ["chart-values.sh", "kubeconform.sh"])
def test_the_second_of_two_charts_is_broken_and_red_under_its_name(tmp_path, script):
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURE, repo)
    broken = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\nnot_a_field: 1\n"
    if script == "chart-values.sh":
        broken = "{{ .Values.missing.value }}\n"
    (repo / "tenant/templates/broken.yaml").write_text(broken)
    results = {}
    for chart in ("secret-store", "tenant"):
        results[chart] = render(repo, tmp_path, script, chart)
    assert results["secret-store"].returncode == 0, results["secret-store"].stderr
    assert results["tenant"].returncode != 0


@needs_tools
@pytest.mark.parametrize("script", ["chart-values.sh", "kubeconform.sh"])
def test_every_ci_values_file_is_rendered(tmp_path, script):
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURE, repo)
    (repo / "tenant/ci/other.yaml").write_text("name: [\n")
    done = render(repo, tmp_path, script, "tenant")
    assert done.returncode != 0 and "other" in done.stdout + done.stderr, done.stdout


@needs_tools
def test_the_library_s_own_target_tests_it(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURE, repo)

    def target():
        env = {**os.environ, "PATH": f"{TOOLS}:{os.environ['PATH']}"}
        make = ["make", "ci-chart-tests", "CHART=app-lib"]
        return subprocess.run(make, cwd=repo, env=env, capture_output=True).returncode

    assert target() == 0
    (repo / "app-lib/templates/_labels.tpl").write_text('{{- define "app-lib.labels" -}}{{- end }}')
    assert target() != 0


def test_the_workflow_runs_one_job_for_each_chart():
    workflow = yaml.safe_load((ROOT / ".github/workflows/reusable-chart.yml").read_text())
    job = workflow["jobs"]["chart"]
    assert job["name"] == "${{ matrix.chart.name }}"
    assert job["strategy"] == {
        "fail-fast": False,
        "matrix": {"chart": "${{ fromJSON(needs.settings.outputs.charts) }}"},
    }
    (check,) = [s for s in job["steps"] if s.get("uses", "") == "$/.github/actions/check-chart"]
    assert check["with"]["chart-directory"] == "${{ matrix.chart.directory }}"
    assert check["with"]["charts-folder"] == "${{ inputs.charts-folder }}"
    ci = yaml.safe_load((ROOT / ".github/workflows/reusable-ci.yml").read_text())
    passed = ci["jobs"]["chart"]["with"]["charts-folder"]
    assert passed == "${{ inputs.charts-folder }}"


@pytest.mark.parametrize("event", ["pull_request", "push"])
def test_the_final_check_passes_on_that_table(repo, tmp_path, event):
    """Every gate that is on has a job that runs it, and no release of images is asked for."""
    plan = planned(repo, tmp_path, event, files(), {})
    modes = {gate: cell["mode"] for gate, cell in plan["gates"].items()}
    ci = yaml.safe_load((ROOT / ".github/workflows/reusable-ci.yml").read_text())
    (step,) = ci["jobs"]["ci-ok"]["steps"]
    jobs = json.loads(step["with"]["jobs"])
    needs = {}
    for job, gates in jobs.items():
        ran = {g for g in gates if final_check.expected(modes, plan["parts"], job, g)}
        report = {g: "success" if g in ran else "skipped" for g in gates}
        result = "success" if ran or not gates else "skipped"
        needs[job] = {"result": result, "outputs": {"report": json.dumps(report)}}
    problems, _ = final_check.check(modes, plan["parts"], needs, jobs, False)
    assert problems == []


def shell_step(repo, tmp_path, charts_only):
    action = yaml.safe_load((ROOT / ".github/actions/check-shell/action.yml").read_text())
    (step,) = [s for s in action["runs"]["steps"] if s.get("name") == "Shellcheck and shfmt"]
    own = tmp_path / "own"
    (own / "scripts/ci").mkdir(parents=True)
    (own / "scripts/ci/shell-lint.sh").write_text("echo linted\n")
    env = {**os.environ, "OWN": str(own), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")}
    env["CHARTS_ONLY"] = charts_only
    return subprocess.run(
        ["bash", "-e", "-c", step["run"]], cwd=repo, env=env, capture_output=True, text=True
    )


@pytest.mark.parametrize(
    ("name", "charts_only", "linted"),
    [("a.sh", "true", True), ("README.md", "true", False), ("README.md", "false", True)],
)
def test_only_a_repository_of_charts_may_have_no_shell_script(
    repo, tmp_path, name, charts_only, linted
):
    commit(repo, {name: "x\n"})
    done = shell_step(repo, tmp_path, charts_only)
    assert done.returncode == 0, done.stderr
    assert ("linted" in done.stdout.split()) is linted
    assert ("no shell script" in done.stdout) is not linted


def test_a_git_that_fails_does_not_skip_the_shell_lint(tmp_path):
    empty = tmp_path / "not-a-repository"
    empty.mkdir()
    done = shell_step(empty, tmp_path, "true")
    assert done.returncode != 0 and "no shell script" not in done.stdout


def test_the_plan_says_to_the_shell_tests_that_it_is_a_repository_of_charts():
    ci = yaml.safe_load((ROOT / ".github/workflows/reusable-ci.yml").read_text())
    passed = ci["jobs"]["shell-policy-tests"]["with"]["charts-only"]
    assert passed == "${{ fromJSON(needs.plan.outputs.plan).gates.lint.reason == 'charts-only' }}"
    called = yaml.safe_load(
        (ROOT / ".github/workflows/reusable-shell-policy-tests.yml").read_text()
    )
    assert called[True]["workflow_call"]["inputs"]["charts-only"]["default"] is False
    (check,) = [
        s
        for s in called["jobs"]["shell"]["steps"]
        if s.get("uses") == "$/.github/actions/check-shell"
    ]
    assert check["with"]["charts-only"] == "${{ inputs.charts-only }}"


LIBRARY = "apiVersion: v2\nname: {}\ntype: library\nversion: 0.1.0\n"


def test_one_chart_that_turns_into_a_library_is_still_rendered(repo, tmp_path):
    """Without charts-folder nothing skips the renders, and Helm refuses to render a library."""
    base = commit(
        repo, {"charts/app/Chart.yaml": "apiVersion: v2\nname: app\n", "project.yaml": "name: x\n"}
    )
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    commit(repo, {"charts/app/Chart.yaml": LIBRARY.format("app")})
    found = chart_settings(repo, tmp_path, "charts/app", base=base, folder="")
    assert found["library"] == "false"


def test_a_chart_of_several_cannot_become_a_library_in_a_pull_request(repo, tmp_path):
    base = commit(repo, files())
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    assert chart_settings(repo, tmp_path, "app-lib", base=base)["library"] == "true"
    commit(repo, {"tenant/Chart.yaml": LIBRARY.format("tenant")})
    said = chart_settings(repo, tmp_path, "tenant", code=2, base=base)
    assert "tenant" in said and "the base" in said


@pytest.mark.parametrize("name", ["ci/edge-values.yml", "ci/other.yml"])
def test_a_values_file_that_no_render_reads_is_red(repo, tmp_path, name):
    commit(repo, files() | {f"tenant/{name}": "a: 1\n"})
    assert name in chart_settings(repo, tmp_path, "tenant", code=2)


@pytest.mark.parametrize(
    ("key", "path"),
    [
        ("secretstore_dir", "stores/secretstore-a.yaml"),
        ("cloudflared_dir", "tunnel/a.yaml"),
    ],
)
def test_manifests_that_no_chart_s_job_would_validate_are_refused(repo, tmp_path, key, path):
    lines = f"name: x\nchart:\n  ci_tests: true\n  {key}: {path.split('/')[0]}\n"
    library = {n: s for n, s in files().items() if n.startswith(("app-lib/", "Makefile"))}
    commit(repo, library | {"project.yaml": lines, path: "a: 1\n"})
    assert key in chart_settings(repo, tmp_path, "app-lib", code=2)
    commit(repo, {"tenant/Chart.yaml": "apiVersion: v2\nname: tenant\n"})
    assert chart_settings(repo, tmp_path, "app-lib")["library"] == "true"


# What says that there is something to build, wherever it lies.
SIGNS = [
    "go.mod",
    "a/Cargo.toml",
    "pom.xml",
    "a/build.gradle",
    "build.gradle.kts",
    "a/App.csproj",
    "Gemfile",
    "composer.json",
    "tools/x.py",
    "tenant/tests/x.ts",
    "tools/x.go",
]
NO_APP = {"lint", "unit-tests", "sast", "signed-images", "sbom", "vulnerability", "licences"}


@pytest.mark.parametrize("side", ["head", "base"])
@pytest.mark.parametrize("sign", SIGNS)
def test_a_manifest_or_a_source_file_on_either_side_keeps_the_gates(repo, tmp_path, sign, side):
    base, head = files(), {}
    if side == "base":
        base, head = base | {sign: "x\n"}, {sign: None}
    else:
        head = {sign: "x\n"}
    plan = planned(repo, tmp_path, "pull_request", base, head)
    found = off(plan)
    assert not {"lint", "unit-tests", "sast"} & set(found)
    assert not [g for g in NO_APP if found.get(g) in ("charts-only", "no-code", "no-images")]
    assert plan["parts"]["kind"] == "run"


def test_a_listed_manifest_folder_keeps_the_gates(repo, tmp_path):
    listed = {"project.yaml": "name: x\nmanifest_folders: [web]\n", "web/package.json": "{}\n"}
    plan = planned(repo, tmp_path, "push", files() | listed, {})
    assert not {"lint", "unit-tests", "sast"} & set(off(plan))


RELEASE = (
    "on: push\njobs:\n  images:\n    uses: lodestar-platform/pipelines/.github/workflows/"
    "reusable-build-sign-attest.yml@v1.0.0\n"
)


@pytest.mark.parametrize("side", ["head", "base"])
def test_a_release_of_images_keeps_its_gates(repo, tmp_path, side):
    name = ".github/workflows/release.yml"
    base = files() | ({name: RELEASE} if side == "base" else {})
    head = {name: None} if side == "base" else {name: RELEASE}
    plan = planned(repo, tmp_path, "pull_request", base, head)
    assert not {"lint", "unit-tests", "sast"} & set(off(plan))
    main = planned_again(repo, tmp_path) if side == "head" else None
    if main:
        assert not {"signed-images", "sbom", "vulnerability", "licences"} & set(off(main))


def planned_again(repo, tmp_path):
    return run(repo, tmp_path, "push", CHARTS_FOLDER=".")[0]


@pytest.mark.parametrize("app", [{}, {"src/a.py": "1\n"}], ids=["no-app", "backend"])
def test_one_chart_keeps_its_reason_for_the_cluster_tests(repo, tmp_path, app):
    """A `chart` block without its folder: the chart gate runs, the cluster tests have no chart."""
    project = {"project.yaml": "name: x\nchart: {}\n"}
    commit(repo, project | app)
    plan = run(repo, tmp_path, "push")[0]
    assert plan["parts"]["chart"] == "run"
    assert off(plan)["kind"] == "no-chart"


def action_env(action, variable):
    steps = yaml.safe_load((ROOT / ".github/actions" / action / "action.yml").read_text())
    return [s["env"][variable] for s in steps["runs"]["steps"] if variable in s.get("env", {})]


@pytest.mark.parametrize(
    ("action", "variable", "expressions"),
    [
        ("plan-gates", "CHARTS_FOLDER", ["inputs.charts-folder"]),
        ("check-part-settings", "CHARTS_FOLDER", ["inputs.charts-folder"]),
        ("check-chart", "CHARTS_FOLDER", ["inputs.charts-folder"] * 2),
        ("check-chart", "CHART_EVERY_VALUES", ["steps.settings.outputs.every-values"] * 2),
        ("check-shell", "CHARTS_ONLY", ["inputs.charts-only"]),
    ],
)
def test_the_actions_hand_the_settings_to_their_scripts(action, variable, expressions):
    assert action_env(action, variable) == ["${{ " + one + " }}" for one in expressions]
