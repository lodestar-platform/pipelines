"""kustomization_paths.py: what a kustomization may load before scan-k8s.sh starts Kubescape."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "infra/security/local/kustomization_paths.py"
URL = "https://h.example/x.yaml"


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    for folder in ("k/github.com/o/r", "k/v1.2", "base", "node_modules/x", "k/a.git"):
        (root / folder).mkdir(parents=True)
    for name in (
        "k/pod.yaml",
        "k/plugin.yaml",
        "node_modules/x/kustomization.yaml",
        "k/=x",
        "k/a:b",
    ):
        (root / name).write_text("{}\n")
    (root / "base/kustomization.yaml").write_text("resources: []\n")
    (tmp_path / "outside").mkdir()
    (root / "k/out").symlink_to(tmp_path / "outside")
    (root / "k/modules").symlink_to("../node_modules")
    (root / "a/b/c").mkdir(parents=True)
    (root / "outside").mkdir()
    (root / "a/b/modules/x").mkdir(parents=True)
    (root / "k/deep").symlink_to("../a/b/c")
    return root


def check(project, text, name="kustomization.yaml"):
    (project / "k" / name).write_text(text)
    command = [sys.executable, "-I", str(SCRIPT), str(project)]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    assert done.stderr == ""
    return done.returncode, done.stdout


@pytest.mark.parametrize(
    "text",
    [
        "resources: [pod.yaml, ../base, ./github.com/o/r, ./v1.2/../pod.yaml]",
        "Resources: [pod.yaml]",
        "bases: [../base]\ncomponents: [../base]\ncrds: [pod.yaml]\nconfigurations: [pod.yaml]",
        "commonLabels: {path: 'https://h.example', a: 'g::x'}\nimages: [{name: h.example/o/r}]",
        "patches: [{patch: '[{op: add, path: /a, value: https://h.example}]'}, {path: pod.yaml}]",
        "patchesStrategicMerge: [pod.yaml, '{a: https://h.example}', \"a: 1\\nb: https://h.example\\n\"]",
        "configMapGenerator: [{name: a, files: [pod.yaml, n=pod.yaml], literals: ['u=https://h.example']}]",
        "secretGenerator: [{name: a, envs: [pod.yaml]}]\nopenapi: {path: pod.yaml}",
        'transformers: [plugin.yaml, "kind: PrefixTransformer\\nfieldSpecs: [{path: a/b}]\\n"]',
        "replacements: [{path: pod.yaml}, {source: {kind: A}, targets: [{fieldPaths: [a.b]}]}]",
        "resources:",
    ],
)
def test_plain_paths_of_the_project_are_accepted(project, text):
    assert check(project, text) == (0, "")


FORM = "is not a plain relative path"
HOST = "begins like a host name"
BAD = {
    URL: FORM,
    "github.com/o/r": HOST,  # there is such a folder: Kustomize asks the host first
    "v1.2": HOST,
    "git::pod.yaml": FORM,
    "gh:o/r": FORM,
    "git@h.example:o/r": FORM,
    "a:b": FORM,
    "pod.yaml?ref=v1": FORM,
    ".//pod.yaml": FORM,
    "./a.git": FORM,
    "./a.GIT/x": FORM,
    "./_git/x": FORM,
    "/etc/passwd": FORM,
    " pod.yaml": FORM,
    "pod\\yaml": FORM,
    "": FORM,
    "../../outside": "is outside the project",
    "out": "is outside the project",
    "../node_modules/x": "is in a folder that is not scanned",
    "modules/x": "is in a folder that is not scanned",
    "missing": "is no file of the project",
    # the system reads base and a folder of the project; Kustomize, k/deep/.. being k, leaves it
    "deep/../../../outside": "goes through a link and back",
    "deep/../modules/x": "goes through a link and back",
}


@pytest.mark.parametrize(("path", "why"), BAD.items())
def test_anything_else_is_refused(project, path, why):
    code, out = check(project, "resources: ['" + path + "']")
    assert code == 1
    assert why in out


@pytest.mark.parametrize(
    "text",
    [
        "resources: [%s]",
        "Resources: [%s]",
        "re\u017fources: [%s]",
        "RESOURCES: [%s]",
        "resources: %s",
        "bases: [%s]",
        "components: [%s]",
        "crds: [%s]",
        "configurations: [%s]",
        "generators: [%s]",
        "transformers: [%s]",
        "validators: [%s]",
        "patches: [{path: %s}]",
        "patches: [{Path: %s}]",
        "patchesJson6902: [{target: {}, path: %s}]",
        "patchesStrategicMerge: [%s]",
        "replacements: [{path: %s}]",
        "openapi: {path: %s}",
        "configMapGenerator: [{name: a, files: [%s]}]",
        "configMapGenerator: [{name: a, files: ['n=%s']}]",
        "configMapGenerator: [{name: a, env: %s}]",
        "secretGenerator: [{name: a, envs: [%s]}]",
        "helmCharts: [{name: a, repo: %s}]",
        "helmCharts: [{name: a, valuesFile: %s}]",
        "helmCharts: [{name: a, additionalValuesFiles: [%s]}]",
        "helmGlobals: {chartHome: %s}",
        'transformers: ["kind: PatchTransformer\\npath: %s\\n"]',
        'generators: ["kind: ConfigMapGenerator\\nfiles: [%s]\\n"]',
        "x: &a {resources: [%s]}\n<<: *a",
    ],
)
def test_every_field_that_loads_is_checked(project, text):
    for path in (URL, "../../outside"):
        assert check(project, text % path)[0] == 1


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("resource: [pod.yaml]", "the key resource is not known here"),
        ("resources: [pod.yaml]\nResources: [pod.yaml]", "the key resources is given twice"),
        ("resources: [pod.yaml]\nresources: [pod.yaml]", "the key resources is given twice"),
        ("resources: [!!binary cG9kLnlhbWw=]", "it cannot be read"),
        ("x: &a {resources: [pod.yaml]}\nresources: ['https://h.example']\n<<: *a", "a merge key"),
        ("commonLabels: &a {b: c}\nlabels: [{<<: *a}]", "a merge key"),
        ("resources: [pod.yaml]\n'<<': {resources: ['https://h.example']}", "a merge key"),
        ("resources: [", "it cannot be read"),
        ("resources: [pod.yaml]\n---\nresources: [pod.yaml]", "it is not one mapping"),
        ("[pod.yaml]", "it is not one mapping"),
        ("resources: [{a: b}]", "is no path"),
        ("transformers: [../base]", "is a folder: name the plugin's file"),
        ('transformers: ["x\\n/../../node_modules/x"]', "is no mapping"),
        ('generators: ["x\\n/../../../outside"]', "is no mapping"),
        ('validators: ["# only a comment\\n#"]', "is no mapping"),
        ('patchesStrategicMerge: ["x\\n/../../node_modules/x"]', "is no mapping"),
        ('transformers: ["a: b\\n /../../node_modules/x"]', "is a path too"),
        ('patches: ["{a: b}/../pod.yaml"]', "it cannot be read"),
        ("helmCharts: [{name: a}]", "helmcharts runs helm"),
    ],
)
def test_the_reason_is_named(project, text, why):
    code, out = check(project, text)
    assert code == 1
    assert out.startswith("k/kustomization.yaml: ")
    assert why in out


@pytest.mark.parametrize("name", ["kustomization.yml", "Kustomization"])
def test_every_name_of_a_kustomization_is_read(project, name):
    assert check(project, f"resources: ['{URL}']", name)[0] == 1


def test_a_text_that_is_also_a_file_is_refused(project):
    (project / "k/a: b\n c").symlink_to("../node_modules/x")
    code, out = check(project, 'transformers: ["a: b\\n c"]')
    assert (code, "is a path too" in out) == (1, True)


def test_two_kustomizations_in_one_folder_are_refused(project):
    (project / "k/Kustomization").write_text("resources: []\n")
    code, out = check(project, "resources: []")
    assert (code, out) == (1, "k: it holds Kustomization and kustomization.yaml\n")


def test_a_plugins_file_is_read_and_a_linked_kustomization_is_refused(project):
    (project / "k/plugin.yaml").write_text(f"kind: PatchTransformer\npath: {URL}\n")
    assert check(project, "transformers: [plugin.yaml]")[0] == 1
    (project / "k/kustomization.yaml").unlink()
    (project / "k/kustomization.yaml").symlink_to("pod.yaml")
    done = subprocess.run(
        [sys.executable, str(SCRIPT), str(project)], capture_output=True, text=True
    )
    assert (done.returncode, "it is a link" in done.stdout) == (1, True)


def test_misuse_exits_2(tmp_path):
    for arguments in ([], [str(tmp_path / "none")]):
        done = subprocess.run([sys.executable, str(SCRIPT), *arguments], capture_output=True)
        assert done.returncode == 2
