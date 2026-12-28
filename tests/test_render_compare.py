"""Two renders of a chart are the same, or the report names what differs."""

import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "render_compare.py"

CONFIG = """\
# Source: app/templates/configmap.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: team-a
  labels:
    app.kubernetes.io/name: app
    helm.sh/chart: app-1.0.0
data:
  mode: "on"
"""
DEPLOYMENT = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 2
  template:
    metadata:
      labels:
        helm.sh/chart: app-1.0.0
    spec:
      containers:
        - name: web
          args: [a, b]
        - name: side
"""
SECRET = """\
apiVersion: v1
kind: Secret
metadata:
  name: token
stringData:
  password: hunter2-first
"""


def render(*documents):
    return "".join(f"---\n{d}" for d in documents)


def compare(tmp_path, first, second):
    for name, text in (("first.yaml", first), ("second.yaml", second)):
        if text is not None:
            (tmp_path / name).write_text(text)
    return subprocess.run(
        [sys.executable, str(SCRIPT), "first.yaml", "second.yaml"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )


def different(tmp_path, first, second):
    done = compare(tmp_path, first, second)
    assert done.returncode == 1, done.stdout + done.stderr
    return done.stdout.splitlines()


BASE = render(CONFIG, DEPLOYMENT, SECRET)


def test_the_same_but_for_what_the_rule_allows_is_equal(tmp_path):
    reordered = """\
data: {mode: "on"}
kind: ConfigMap
apiVersion: v1
metadata:
  labels: {helm.sh/chart: app-lib-9.9.9, app.kubernetes.io/name: app}
  namespace: team-a
  name: settings
"""
    deployment = DEPLOYMENT.replace("helm.sh/chart: app-1.0.0", "helm.sh/chart: other-2")
    second = "---\n# only a comment\n" + render(SECRET, deployment, reordered) + "---\n"
    done = compare(tmp_path, BASE, second)
    assert done.returncode == 0, done.stdout + done.stderr


def test_a_changed_label(tmp_path):
    lines = different(tmp_path, BASE, BASE.replace("name: app\n", "name: api\n"))
    assert lines == [
        'ConfigMap team-a/settings: metadata.labels["app.kubernetes.io/name"]: changed'
    ]


def test_the_chart_label_is_dropped_only_where_it_is_a_label(tmp_path):
    selector = DEPLOYMENT.replace(
        "  replicas: 2\n",
        "  replicas: 2\n  selector: {matchLabels: {helm.sh/chart: app-1.0.0}}\n",
    )
    lines = different(
        tmp_path,
        selector,
        selector.replace(
            "matchLabels: {helm.sh/chart: app-1", "matchLabels: {helm.sh/chart: app-2"
        ),
    )
    assert lines == ['Deployment -/web: spec.selector.matchLabels["helm.sh/chart"]: changed']


def test_a_missing_and_a_new_document(tmp_path):
    assert different(tmp_path, BASE, render(CONFIG, DEPLOYMENT)) == [
        "Secret -/token: missing in the second render"
    ]
    assert different(tmp_path, render(CONFIG, DEPLOYMENT), BASE) == [
        "Secret -/token: only in the second render"
    ]


@pytest.mark.parametrize("both", [False, True], ids=["one-side", "both-sides"])
def test_a_doubled_document(tmp_path, both):
    doubled = render(CONFIG, CONFIG, DEPLOYMENT, SECRET)
    lines = different(tmp_path, doubled if both else BASE, doubled)
    sides = ["first", "second"] if both else ["second"]
    assert lines == [f"ConfigMap team-a/settings: 2 times in the {side} render" for side in sides]


@pytest.mark.parametrize(
    ("old", "new", "path"),
    [
        ("args: [a, b]", "args: [b, a]", "spec.template.spec.containers[0].args"),
        (
            "- name: web\n          args: [a, b]\n        - name: side",
            "- name: side\n        - name: web\n          args: [a, b]",
            "spec.template.spec.containers",
        ),
    ],
)
def test_a_changed_order_in_a_list(tmp_path, old, new, path):
    assert old in DEPLOYMENT
    lines = different(tmp_path, DEPLOYMENT, DEPLOYMENT.replace(old, new))
    assert lines == [f"Deployment -/web: {path}: changed order"]


def test_added_and_removed_keys_and_items(tmp_path):
    changed = DEPLOYMENT.replace("replicas: 2", "paused: true").replace("[a, b]", "[a]")
    assert different(tmp_path, DEPLOYMENT, changed) == [
        "Deployment -/web: spec.paused: only in the second render",
        "Deployment -/web: spec.replicas: missing in the second render",
        "Deployment -/web: spec.template.spec.containers[0].args[1]: missing in the second render",
    ]


@pytest.mark.parametrize(("old", "new"), [('"on"', "on"), ('"on"', '"off"')])
def test_a_value_of_another_type_is_a_change(tmp_path, old, new):
    lines = different(tmp_path, CONFIG, CONFIG.replace(old, new))
    assert lines == ["ConfigMap team-a/settings: data.mode: changed"]


def test_one_is_not_true(tmp_path):
    changed = DEPLOYMENT.replace("replicas: 2", "replicas: 1")
    lines = different(tmp_path, changed, changed.replace("replicas: 1", "replicas: true"))
    assert lines == ["Deployment -/web: spec.replicas: changed"]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (SECRET, SECRET.replace("hunter2-first", "hunter2-second")),
        (SECRET, SECRET + "  other: hunter2-second\n"),
        (SECRET, SECRET.replace("stringData:\n  password:", "stringData: [hunter2-second]\n#")),
        (render(SECRET), render(SECRET, SECRET)),
    ],
)
def test_no_value_is_printed(tmp_path, first, second):
    done = compare(tmp_path, first, second)
    assert done.returncode == 1 and "Secret -/token" in done.stdout
    assert "hunter2" not in done.stdout + done.stderr


@pytest.mark.parametrize(
    "broken",
    [
        "a: [hunter2\n",
        "password: hunter2: x\n",
        SECRET + "  password: hunter2-again\n",
        SECRET + "  when: 2026-13-45\n",
        SECRET + "  x: !hunter2 y\n",
        "- hunter2\n",
        "data: {password: hunter2}\n",
        "kind: Secret\ndata: {password: hunter2}\n",
        "",
        "---\n# nothing\n---\n",
    ],
    ids=[
        "syntax",
        "mapping",
        "doubled-key",
        "bad-date",
        "tag",
        "not-a-mapping",
        "no-kind",
        "no-name",
        "empty",
        "comments-only",
    ],
)
@pytest.mark.parametrize("side", ["first", "second"])
def test_an_unreadable_or_empty_render_is_an_error(tmp_path, broken, side):
    pair = (broken, BASE) if side == "first" else (BASE, broken)
    done = compare(tmp_path, *pair)
    assert done.returncode == 2, done.stdout + done.stderr
    assert f"{side}.yaml" in done.stderr
    assert "hunter2" not in done.stdout + done.stderr


def test_two_empty_renders_are_not_equal(tmp_path):
    assert compare(tmp_path, "", "").returncode == 2


def test_a_name_cannot_add_a_line_to_the_log(tmp_path):
    odd = CONFIG.replace("name: settings", 'name: "a\\n::error::x"')
    lines = different(tmp_path, BASE, BASE + render(odd))
    assert len(lines) == 1 and not lines[0].startswith("::")


@pytest.mark.parametrize("args", [[], ["a"], ["a", "b", "c"], ["nowhere", "nowhere"]])
def test_misuse(tmp_path, args):
    done = subprocess.run(
        [sys.executable, str(SCRIPT), *args], cwd=tmp_path, capture_output=True, text=True
    )
    assert done.returncode == 2 and done.stderr


def test_folders_as_helm_writes_them(tmp_path):
    for side, names in (("a", ("x.yaml", "y.yaml")), ("b", ("all.yaml",))):
        templates = tmp_path / side / "app" / "templates"
        templates.mkdir(parents=True)
        if side == "a":
            (templates / names[0]).write_text(CONFIG)
            (templates / names[1]).write_text(DEPLOYMENT)
        else:
            (templates / names[0]).write_text(render(DEPLOYMENT, CONFIG))

    def run():
        return subprocess.run(
            [sys.executable, str(SCRIPT), "a", "b"], cwd=tmp_path, capture_output=True, text=True
        )

    assert run().returncode == 0
    (tmp_path / "b" / "app" / "templates" / "all.yaml").unlink()
    assert run().returncode == 2
