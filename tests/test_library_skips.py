"""scripts/library_skips.py: only a skip that a signed library's package holds counts as its own.
With the real helm. That the package is the signed one is test_chart_libraries.py's subject."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_chart_libraries import Project as Signed
from test_chart_libraries import package

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "library_skips.py"
CHART = "apiVersion: v2\nname: app-lib\nversion: 0.1.0\ntype: library\n"
SKIP = "checkov.io/skip1: CKV_K8S_11=no CPU limit"
ALL = """{{- define "app-lib.all" -}}
{{ include "app-lib.config" . }}
---
{{ include "app-lib.deployment" . }}
{{- end }}
"""
CONFIG = """{{- define "app-lib.config" -}}
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}
  annotations:
    checkov.io/skip1: CKV_K8S_21=the namespace comes from the release
data: {{ toYaml .Values.data | nindent 2 }}
{{- end }}
"""
DEPLOYMENT = """{{- define "app-lib.deployment" -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}
  namespace: {{ .Values.namespace }}
  annotations:
    @SKIP@
    checksum/config: {{ include "app-lib.config" . | sha256sum }}
    {{- with .Values.annotations }}{{ toYaml . | nindent 4 }}{{ end }}
spec:
  template:
    metadata:
      annotations: {{ toYaml .Values.podAnnotations | nindent 8 }}
    spec:
      containers: [{name: app, image: {{ .Values.image | quote }}}]
{{- end }}
""".replace("@SKIP@", SKIP)
VALUES = """data: {a: b}
namespace: web
annotations: {}
podAnnotations: {}
image: x
"""
INCLUDE = '{{ include "app-lib.all" . }}\n'
CHARTS = "charts/app/"
CONFIGMAP = [CHARTS, "CKV_K8S_21", "ConfigMap.default.release-name", 1]
WORKLOAD = [CHARTS, "CKV_K8S_11", "Deployment.web.release-name", 1]


class Project(Signed):
    def __init__(self, tmp: Path, **templates: str):
        super().__init__(tmp)
        parts = {"all": ALL, "config": CONFIG, "deployment": DEPLOYMENT, **templates}
        files = [(f"app-lib/templates/_{name}.tpl", text) for name, text in parts.items()]
        self.vendor(package(members=[("app-lib/Chart.yaml", CHART), *files]))
        (self.chart / "templates").mkdir()
        self.write("templates/app.yaml", INCLUDE)
        self.write("values.yaml", VALUES)

    def write(self, name: str, text: str) -> None:
        path = self.chart / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def rows(self, charts=(CHARTS,)) -> tuple[list, str]:
        """The list, from the files that the scan leaves: the charts and their render."""
        scan, rendered = self.tmp / "scan", self.tmp / "render"
        scan.mkdir(exist_ok=True)
        (scan / "charts").write_text("".join(f"{one}\0" for one in charts))
        path = f"{ROOT / '.tools/bin'}:{os.environ['PATH']}"
        for number, chart in enumerate(charts):
            values = self.root / chart / "ci/identity.yaml"
            given = ["-f", values] if values.exists() else []
            shutil.rmtree(rendered / str(number), ignore_errors=True)
            out = ["--output-dir", rendered / str(number)]
            argv = ["helm", "template", self.root / chart, *out, *given]
            subprocess.run(argv, env={"PATH": path, "HOME": str(self.tmp)}, capture_output=True)
        return self.judge(scan, rendered, path)

    def judge(self, scan: Path, rendered: Path, path: str) -> tuple[list, str]:
        done = subprocess.run(
            [sys.executable, SCRIPT, scan, rendered, self.tmp / "out.json"],
            cwd=self.root,
            env={"PATH": path, "HOME": str(self.tmp), "RUNNER_TEMP": str(self.tmp)},
            capture_output=True,
            text=True,
            check=False,
        )
        said = done.stdout + done.stderr
        assert done.returncode == 0, said
        return json.loads((self.tmp / "out.json").read_text()), said


def test_the_skips_of_the_package_are_listed_also_when_a_checksum_holds_one(tmp_path):
    project = Project(tmp_path)
    before = {p: p.read_bytes() for p in project.root.rglob("*") if p.is_file()}
    assert project.rows()[0] == [WORKLOAD, CONFIGMAP]
    assert {p: p.read_bytes() for p in project.root.rglob("*") if p.is_file()} == before


def test_the_render_s_values_count_and_a_library_in_a_name_of_its_own(tmp_path):
    project = Project(tmp_path)
    project.write("ci/identity.yaml", "namespace: other\n")
    assert project.rows()[0][0][2] == "Deployment.other.release-name"


@pytest.mark.parametrize(
    "annotations",
    [
        "{checkov.io/skip2: CKV_K8S_40=mine}",
        "{checkov.io/skip2: CKV_K8S_11=no CPU limit}",
        "{bridgecrew.io/skip9: CKV_K8S_40=mine}",
        '{"check\\u006fv.io/skip2": CKV_K8S_40=mine}',
        '{"a": "b\\nx: y", "CHECKOV.io/skip3": CKV_K8S_40=mine}',
    ],
)
@pytest.mark.parametrize("place", ["annotations", "podAnnotations"])
def test_an_object_with_a_skip_from_a_value_gives_none(tmp_path, place, annotations):
    project = Project(tmp_path)
    project.write("values.yaml", VALUES.replace(f"\n{place}: {{}}", f"\n{place}: {annotations}"))
    assert project.rows()[0] == [CONFIGMAP]


def test_the_same_key_twice_gives_none(tmp_path):
    project = Project(tmp_path)
    twice = "{checkov.io/skip1: CKV_K8S_40=mine}"
    project.write("values.yaml", VALUES.replace("\nannotations: {}", f"\nannotations: {twice}"))
    rows, said = project.rows()
    assert rows == [] and "repeated" in said


def test_an_annotation_without_a_skip_changes_nothing(tmp_path):
    project = Project(tmp_path)
    project.write("values.yaml", VALUES.replace("\nannotations: {}", "\nannotations: {a: b}"))
    assert project.rows()[0] == [WORKLOAD, CONFIGMAP]


MINE = """apiVersion: v1
kind: Pod
metadata:
  name: mine
  annotations: {checkov.io/skip1: CKV_K8S_11=no CPU limit}
"""


SAME = MINE.replace("Pod", "Deployment").replace(": mine", ": release-name\n  namespace: web")


@pytest.mark.parametrize(
    ("template", "expected"),
    [
        pytest.param(MINE, [WORKLOAD, CONFIGMAP], id="an-object-of-its-own"),
        pytest.param(SAME, [CONFIGMAP], id="an-object-of-the-library-s-name"),
        pytest.param(
            '{{ define "app-lib.deployment" }}' + MINE + "{{ end }}", [CONFIGMAP], id="override"
        ),
        pytest.param(
            '{{ define "app-lib.config" }}'
            + CONFIG.split("\n", 1)[1].replace("data:", "immutable: true\ndata:"),
            [],
            id="override-with-the-library-s-skip",
        ),
        pytest.param(
            "apiVersion: v1\nkind: List\nitems:\n  - "
            + SAME.replace("\n", "\n    ").rstrip()
            + "\n",
            [CONFIGMAP],
            id="in-a-list",
        ),
    ],
)
def test_what_a_template_of_the_project_makes_or_changes_gives_none(tmp_path, template, expected):
    project = Project(tmp_path)
    project.write("templates/zz.yaml", template)
    assert project.rows()[0] == expected


LABELS = SAME.replace("name: release-name", "labels: {release: name}")
NESTED = "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: List\n  items:\n  - "


@pytest.mark.parametrize("name", ["", "generateName: release-", "name: ''", "name: null"])
def test_an_object_without_a_name_ends_it(tmp_path, name):
    """Checkov names it by its labels, so it can have the name of the library's object."""
    project = Project(tmp_path)
    project.write("templates/zz.yaml", LABELS.replace("labels:", f"{name}\n  labels:"))
    rows, said = project.rows()
    assert rows == [] and "without a name" in said


def test_a_library_object_that_checkov_does_not_read_gives_no_row_to_another(tmp_path):
    """Checkov opens one list, not a list in a list."""
    project = Project(tmp_path)
    include = '{{ include "app-lib.deployment" . | nindent 4 | trim }}\n'
    project.write("templates/app.yaml", '{{ include "app-lib.config" . }}\n')
    project.write("templates/a.yaml", NESTED + include)
    assert project.rows()[0] == [WORKLOAD, CONFIGMAP]
    project.write("templates/b.yaml", LABELS)
    assert project.rows()[0] == []


def test_a_project_that_does_not_render_the_library_gives_none(tmp_path):
    project = Project(tmp_path)
    project.write("templates/app.yaml", '{{ include "app-lib.config" . }}\n')
    assert project.rows()[0] == [CONFIGMAP]


@pytest.mark.parametrize(
    ("templates", "why"),
    [
        ({"config": CONFIG.replace("toYaml .Values.data", "tpl (toYaml .Values.data) .")}, "tpl"),
        ({"all": ALL.replace("app-lib.all", "app-lib.other")}, "does not render"),
    ],
)
def test_a_library_that_runs_values_or_has_no_all_gives_none(tmp_path, templates, why):
    project = Project(tmp_path, **templates)
    project.write("templates/app.yaml", '{{ include "app-lib.config" . }}\n')
    rows, said = project.rows()
    assert rows == [] and why in said and "::notice" in said


def test_a_comment_may_name_tpl(tmp_path):
    named = {"config": "{{- /* not `tpl`\nhere */ -}}\n" + CONFIG}
    assert len(Project(tmp_path, **named).rows()[0]) == 2


def test_a_signed_chart_that_is_no_library_renders_itself(tmp_path):
    project = Project(tmp_path)
    members = [
        ("app-lib/Chart.yaml", CHART.replace("library", "application")),
        ("app-lib/templates/pod.yaml", MINE.replace("mine", "{{ .Values.name }}")),
        ("app-lib/values.yaml", "name: signed\n"),
    ]
    project.vendor(package(members=members))
    project.write("templates/app.yaml", "")
    assert project.rows()[0] == [[CHARTS, "CKV_K8S_11", "Pod.default.signed", 1]]
    (project.chart / "templates/app.yaml").unlink()
    (project.chart / "templates").rmdir()
    assert len(project.rows()[0]) == 1


def test_a_check_from_a_value_gives_none(tmp_path):
    chosen = DEPLOYMENT.replace("CKV_K8S_11=no CPU limit", "{{ .Values.image }}")
    project = Project(tmp_path, deployment=chosen)
    project.write("values.yaml", VALUES.replace("image: x", "image: CKV_K8S_40=mine"))
    assert project.rows()[0] == [CONFIGMAP]


def test_a_chart_without_a_library_and_one_that_is_broken(tmp_path):
    project = Project(tmp_path)
    for name, text in (("plain", "x"), ("broken", "{{ fail `no` }}")):
        folder = project.root / "charts" / name
        (folder / "templates").mkdir(parents=True)
        (folder / "Chart.yaml").write_text(f"apiVersion: v2\nname: {name}\nversion: 1.0.0\n")
        (folder / "templates/a.yaml").write_text(MINE if text == "x" else text)
    rows, _ = project.rows(("charts/plain/", "charts/broken/", CHARTS))
    assert rows == [WORKLOAD, CONFIGMAP]


def test_the_render_that_the_scan_read_is_judged(tmp_path):
    """A template can use randInt: a second render is not what Checkov read."""
    project = Project(tmp_path)
    assert len(project.rows()[0]) == 2
    (read,) = (tmp_path / "render/0").rglob("app.yaml")
    read.write_text(read.read_text().replace("no CPU limit", "mine"))
    path = f"{ROOT / '.tools/bin'}:{os.environ['PATH']}"
    assert project.judge(tmp_path / "scan", tmp_path / "render", path)[0] == [CONFIGMAP]
    shutil.rmtree(tmp_path / "render")
    assert project.judge(tmp_path / "scan", tmp_path / "render", path)[0] == []


def test_without_the_scan_s_list_nothing_is_written(tmp_path):
    out = tmp_path / "out.json"
    out.write_text("[]")
    done = subprocess.run([sys.executable, SCRIPT, tmp_path, tmp_path, out], check=False)
    assert done.returncode == 1 and not out.exists()
    assert subprocess.run([sys.executable, SCRIPT], check=False).returncode == 2


def test_the_scan_asks_for_the_list_before_it_judges():
    text = (ROOT / ".github/actions/scan-iac/action.yml").read_text()
    order = [text.index(f"scripts/{one}") for one in ("library_skips.py", 'scan_guard.py" skips')]
    assert order == sorted(order)
    assert len(re.findall(r"signed-skips\.json", text)) == 2
