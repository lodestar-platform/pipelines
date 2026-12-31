"""The generator of tenants, `policy/generate/tenants.py`.

The charts are small stand-ins (fixtures/tenants/pass-run/charts). The golden folder holds the whole
output; write it again with: python -c 'import test_tenants as t; t.write_golden()' in tests/.
Whether deploy accepts the output of the real charts cannot be judged here.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "policy" / "generate" / "tenants.py"
FIXTURES = ROOT / "tests" / "fixtures" / "tenants" / "pass-run"
GOLDEN = FIXTURES / "golden"
sys.path.insert(0, str(SCRIPT.parent))
import tenants  # noqa: E402

HELM = shutil.which("helm") or str(ROOT / ".tools" / "bin" / "helm")


def package(chart: Path, into: Path) -> Path:
    into.mkdir(parents=True, exist_ok=True)
    done = subprocess.run(
        [HELM, "package", str(chart), "-d", str(into)], capture_output=True, text=True, check=True
    )
    return Path(done.stdout.split(": ", 1)[1].strip())


class Case:
    """A copy of the fixtures that a test can change, and the run over it."""

    def __init__(self, folder: Path):
        self.folder = folder
        for part in ("registry", "inputs", "charts"):
            shutil.copytree(FIXTURES / part, folder / part)
        (folder / "work").mkdir()
        self.out = folder / "work" / "out"

    def edit(self, path: str, old: str, new: str) -> None:
        text = (self.folder / path).read_text()
        assert old in text, old
        (self.folder / path).write_text(text.replace(old, new, 1))

    def write(self, path: str, text: str) -> None:
        (self.folder / path).parent.mkdir(parents=True, exist_ok=True)
        (self.folder / path).write_text(text)

    def run(self, **changed: str) -> subprocess.CompletedProcess:
        given = {
            "registry": self.folder / "registry",
            "registry-commit": "2" * 40,
            "pipelines-commit": "1" * 40,
            "cluster": "apps",
            "organization": "Example-Org",
            "inputs": self.folder / "inputs",
            "tenant-chart": package(self.folder / "charts" / "tenant", self.folder / "t"),
            "store-chart": package(self.folder / "charts" / "secret-store", self.folder / "s"),
            "helm": HELM,
            "out": self.out,
        }
        given |= {name.replace("_", "-"): value for name, value in changed.items()}
        args = [f"--{name}={value}" for name, value in given.items()]
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, timeout=120
        )

    def files(self) -> dict[str, str]:
        return tree(self.out)

    def refused(self, message: str) -> None:
        done = self.run()
        assert (done.returncode, done.stdout) == (2, ""), done.stderr
        assert message in done.stderr
        assert len(done.stderr.splitlines()) == 1, done.stderr
        assert list(self.out.parent.iterdir()) == [], "something was left behind"


def tree(folder: Path) -> dict[str, str]:
    return {
        path.relative_to(folder).as_posix(): path.read_text()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def write_golden() -> None:
    with tempfile.TemporaryDirectory() as temporary:
        case = Case(Path(temporary))
        assert case.run().returncode == 0
        shutil.rmtree(GOLDEN, ignore_errors=True)
        shutil.copytree(case.out, GOLDEN)


@pytest.fixture
def case(tmp_path):
    return Case(tmp_path)


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    case = Case(tmp_path_factory.mktemp("made"))
    case.done = case.run()
    assert case.done.returncode == 0, case.done.stderr
    return case


def test_the_output_is_the_golden_folder(made):
    assert made.files() == tree(GOLDEN)


def test_the_summary_holds_names_and_counts(made):
    assert made.done.stderr == ""
    assert made.done.stdout.splitlines() == [
        "project billing (managed): billing-qa",
        "waits for its values: billing-qa",
        "project blog (watch): weblog weblog-data",
        "project shop (managed): shop-dev shop-dev-db",
        "written: 1 tenants, image rules of 3 environments",
    ]


def test_the_same_input_gives_the_same_bytes(case, made):
    assert case.run().returncode == 0
    assert case.files() == made.files()


def test_made_from_names_the_two_commits(made):
    assert made.files()["made-from"] == f"pipelines: {'1' * 40}\ninfra: {'2' * 40}\n"


def test_a_watched_project_gets_image_rules_in_audit_and_nothing_else(made):
    files = made.files()
    of_blog = {path for path, text in files.items() if "blog" in path + text or "weblog" in text}
    assert of_blog == {
        "image-rules/blog-dev/deny-image-aliases-dev.yaml",
        "image-rules/blog-dev/verify-images-dev.yaml",
        "image-rules/blog-dev/allow-images-dev.yaml",
    }
    objects = [one for path in of_blog for one in yaml.safe_load_all(files[path])]
    assert sorted(one["kind"] for one in objects) == [
        "ImageValidatingPolicy",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "ValidatingPolicy",
    ]
    for one in objects:
        actions = one["spec"].get("validationActions")
        if one["kind"] != "ValidatingAdmissionPolicy":
            assert actions in (["Audit"], ["Warn", "Audit"]), one["kind"]


@pytest.mark.parametrize(
    ("rules", "actions", "unreachable"),
    [("enforce", ["Deny"], "Fail"), ("audit", ["Audit"], "Ignore")],
)
def test_the_image_rules_of_a_managed_environment(case, rules, actions, unreachable):
    case.edit("registry/projects/shop.yaml", "image_rules: enforce", f"image_rules: {rules}")
    assert case.run().returncode == 0
    files = case.files()
    for name in ("verify-images-dev.yaml", "deny-image-aliases-dev.yaml"):
        spec = yaml.safe_load(files[f"image-rules/shop-dev/{name}"])["spec"]
        assert (spec["validationActions"], spec["failurePolicy"]) == (actions, unreachable)
    allow = files["image-rules/shop-dev/allow-images-dev.yaml"]
    assert "ghcr.io/example-org/shop_app/" in allow


def test_only_the_asked_cluster(case):
    (case.folder / "inputs" / "tenants" / "shop-dev.yaml").unlink()
    assert case.run(cluster="prod").returncode == 0
    assert {path.split("/")[1] for path in case.files() if path.startswith("image-rules/")} == {
        "shop-prod"
    }


def test_a_waiting_environment_gets_its_image_rules_only(made):
    files = made.files()
    assert {path for path, text in files.items() if "billing" in path + text} == {
        "image-rules/billing-qa/deny-image-aliases-qa.yaml",
        "image-rules/billing-qa/verify-images-qa.yaml",
        "image-rules/billing-qa/allow-images-qa.yaml",
    }


def test_the_openbao_entries_are_the_managed_tenants(made):
    assert yaml.safe_load(made.files()["openbao/projects.yaml"]) == {
        "services": [{"name": "shop", "environments": ["dev"], "database": True}]
    }


@pytest.mark.parametrize("name", ["shop-qa.yaml", "weblog.yaml", "blog-dev.yaml"])
def test_a_values_file_without_a_managed_entry(case, name):
    shutil.copy(case.folder / "inputs/tenants/shop-dev.yaml", case.folder / "inputs/tenants" / name)
    case.refused("a values file without a managed entry")


@pytest.mark.parametrize(
    "namespaces",
    ["[shop-dev, shop-data]", "[shop, shop-db]", "[shop-dev-db]", "[shop-dev, shop-dev-db, x]"],
)
def test_the_namespaces_of_a_managed_environment_have_their_names(case, namespaces):
    case.edit("registry/projects/shop.yaml", "[shop-dev, shop-dev-db]", namespaces)
    case.refused("project shop: the namespaces of dev are not shop-dev")


def test_the_database_of_the_values_and_of_the_entry_agree(case):
    case.edit("inputs/tenants/shop-dev.yaml", "database: true", "database: false")
    case.refused("do not agree")


def test_a_tenant_without_a_database(case):
    case.edit("inputs/tenants/shop-dev.yaml", "database: true", "database: false")
    case.edit("registry/projects/shop.yaml", "[shop-dev, shop-dev-db]", "[shop-dev]")
    assert case.run().returncode == 0
    assert not [path for path, text in case.files().items() if "shop-dev-db" in path + text]


@pytest.mark.parametrize("line", ["image_rules: enforce", "secret_store: openbao"])
def test_a_managed_environment_needs_both_fields(case, line):
    case.edit("registry/projects/shop.yaml", f"    {line}\n", "")
    case.refused("needs image_rules and secret_store")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("mode: watch", "mode: watched"),
        ("name: blog", "name: ../blog"),
        ("name: blog", 'name: "blog\\n"'),
        ("name: blog", "name: argocd"),
        ("name: blog", "name: other"),
        ("repository: blog", "repository: .."),
        ("repository: blog", "repository: a/b"),
        ("repository: blog", "repository: shop_app"),
        ("profile: production", "profile: 1"),
        ("profile: production", "owner: someone"),
        ("cluster: apps", "cluster: test"),
        ("[weblog, weblog-data]", "[weblog, kube-system]"),
        ("[weblog, weblog-data]", "[weblog, weblog]"),
        ("[weblog, weblog-data]", "[]"),
        ("[weblog, weblog-data]", '["web/log"]'),
        ("  dev:\n", "  test:\n"),
        ("accept_own_signer: true", "allow_images: [postgres]"),
    ],
)
def test_one_bad_entry_stops_the_whole_run(case, old, new):
    case.edit("registry/projects/blog.yaml", old, new)
    case.refused("")


def test_a_rule_of_the_schema_that_is_not_known_is_refused(case):
    case.edit("registry/project.schema.json", '"minItems": 1', '"maxItems": 9')
    case.refused("maxItems")


@pytest.mark.parametrize("path", ["registry/projects/note.txt", "inputs/tenants/..yaml"])
def test_another_file_is_refused(case, path):
    case.write(path, "a: 1\n")
    case.refused("")


@pytest.mark.parametrize(
    "path",
    ["registry/projects/blog.yaml", "registry/projects", "inputs/platform.yaml", "registry"],
)
def test_a_link_is_refused(case, path):
    moved = case.folder / "moved"
    (case.folder / path).rename(moved)
    (case.folder / path).symlink_to(moved)
    case.refused("--")


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("registry_commit", "main"),
        ("pipelines_commit", "A" * 40),
        ("cluster", "test"),
        ("organization", "a/b"),
    ],
)
def test_an_option_of_another_form(case, option, value):
    done = case.run(**{option: value})
    assert done.returncode == 2 and option.replace("_", "-") in done.stderr
    assert not case.out.exists()


def test_the_folder_of_the_output_must_not_exist(case):
    case.out.mkdir()
    done = case.run()
    assert done.returncode == 2 and "--out exists" in done.stderr
    assert list(case.out.iterdir()) == []


@pytest.mark.parametrize(
    ("path", "old", "new", "message"),
    [
        ("charts/secret-store/Chart.yaml", "1.1.0", "1.0.9", "older than 1.1.0"),
        ("charts/secret-store/Chart.yaml", "name: secret-store", "name: x", "another chart"),
        ("charts/tenant/Chart.yaml", "name: tenant", "name: x", "another chart"),
    ],
)
def test_the_charts_given(case, path, old, new, message):
    case.edit(path, old, new)
    case.refused(message)


def thing(kind, namespace="shop-dev", version="v1", name="x", more=""):
    where = f", namespace: {namespace}" if namespace else ""
    return f"apiVersion: {version}\nkind: {kind}\nmetadata: {{name: {name}{where}{more}}}\n"


RBAC = "rbac.authorization.k8s.io/v1"
HOOKED = ", annotations: {helm.sh/hook: pre-install}"
BAD_OBJECTS = {
    "a Secret": (thing("Secret"), "made a Secret"),
    "a hook": (thing("ServiceAccount", more=HOOKED), "a hook"),
    "a cluster-wide kind": (thing("ClusterRole", None, RBAC), "may not have"),
    "a list": (thing("List"), "may not have"),
    "another namespace": (thing("ServiceAccount", "kube-system"), "outside"),
    "no namespace": (thing("ServiceAccount", None), "outside"),
    "another Namespace": (thing("Namespace", None, name="other"), "outside"),
    "in argocd": (thing("ServiceAccount", "argocd"), "outside"),
    "two dots in a name": (thing("ServiceAccount", name="a..b"), "no file can have"),
    "a path as a name": (thing("ServiceAccount", name="a/../b"), "no file can have"),
}


@pytest.mark.parametrize("chart", ["tenant", "secret-store"])
@pytest.mark.parametrize("bad", BAD_OBJECTS)
def test_what_a_chart_may_not_make(case, chart, bad):
    text, message = BAD_OBJECTS[bad]
    # The store's objects name no namespace: there "no namespace" is the normal form.
    if chart == "secret-store" and bad == "no namespace":
        pytest.skip("the generator sets it")
    if chart == "secret-store" and bad == "another Namespace":
        message = "may not have"  # the store makes no Namespace
    case.write(f"charts/{chart}/templates/bad.yaml", text)
    case.refused(message)


# A marker in every private field of the inputs: none may show, at whatever stage a run fails.
MARKERS = (
    "MARKPLATFORM",
    "MARKPKEY",
    "MARKAPPREPO",
    "MARKREVISION",
    "MARKPATH",
    "MARKVALUES",
    "MARKAKEY",
    "MARKDEPLOYER",
    "MARKDRIFT",
    "MARKEXTRA",
)
FAILS = "{{ fail (toJson .Values) }}\n"
NOT_YAML = "a: {{ toJson .Values }}: [\n"
LEAKS = {
    "platform.yaml is no YAML": ("inputs/platform.yaml", "approvers:", "approvers: ["),
    "platform.yaml form": ("inputs/platform.yaml", "signing_keys:", "signing_keys: {}\nx:"),
    "a repeated key": ("inputs/platform.yaml", "approvers:", "MARKEXTRA: 1\nMARKEXTRA:"),
    "values are no YAML": ("inputs/tenants/shop-dev.yaml", "sync: {", "sync: {["),
    "a key that is not known": ("inputs/tenants/shop-dev.yaml", "sync:", "MARKEXTRA:"),
    "values form": ("inputs/tenants/shop-dev.yaml", "database: true", "database: MARKEXTRA"),
    "environment": ("inputs/tenants/shop-dev.yaml", "environment: dev", "environment: MARKEXTRA"),
    "the tenant chart fails": ("charts/tenant/templates/bad.yaml", None, FAILS),
    "the chart makes what helm cannot read": ("charts/tenant/templates/bad.yaml", None, NOT_YAML),
    "a Secret with the values": (
        "charts/tenant/templates/bad.yaml",
        None,
        "apiVersion: v1\nkind: Secret\nmetadata: {name: x}\nstringData: {{ toJson .Values }}\n",
    ),
    "a value as a name": (
        "charts/tenant/templates/bad.yaml",
        None,
        thing("ConfigMap", name="{{ .Values.deployer.name | quote }}"),
    ),
    "a value as a kind": (
        "charts/tenant/templates/bad.yaml",
        None,
        thing("{{ .Values.drift.name | quote }}"),
    ),
    "the store chart fails": ("charts/secret-store/templates/bad.yaml", None, FAILS),
}


@pytest.mark.parametrize("stage", LEAKS)
def test_no_private_value_is_said(case, stage):
    for path, old, new in [
        ("inputs/platform.yaml", "example-org/deploy", "MARKPLATFORM"),
        ("inputs/platform.yaml", "00000000000000A1", "MARKPKEY"),
        ("inputs/tenants/shop-dev.yaml", "example-org/shop", "MARKAPPREPO"),
        ("inputs/tenants/shop-dev.yaml", "revision: main", "revision: MARKREVISION"),
        ("inputs/tenants/shop-dev.yaml", "charts/app", "MARKPATH"),
        ("inputs/tenants/shop-dev.yaml", "values.dev.yaml", "MARKVALUES"),
        ("inputs/tenants/shop-dev.yaml", "00000000000000B2", "MARKAKEY"),
        ("inputs/tenants/shop-dev.yaml", "deployer@", "MARKDEPLOYER@"),
        ("inputs/tenants/shop-dev.yaml", "drift@", "MARKDRIFT@"),
    ]:
        case.edit(path, old, new)
    path, old, new = LEAKS[stage]
    if old is None:
        case.write(path, new)
    else:
        case.edit(path, old, new)
    done = case.run()
    assert done.returncode == 2 and not case.out.exists()
    said = done.stdout + done.stderr
    assert not [marker for marker in MARKERS if marker in said], said
    if "YAML" in stage or stage == "a repeated key":
        assert "YAML" in said, said  # the file or the chart is named, not only an error's type


def test_an_error_of_the_program_is_named_by_its_type_only(case, monkeypatch, capsys):
    def broken(*_):
        raise TypeError("MARKDEPLOYER")

    monkeypatch.setattr(tenants, "generate", broken)
    args = [
        f"--{name}={value}"
        for name, value in {
            "registry": case.folder / "registry",
            "registry-commit": "2" * 40,
            "pipelines-commit": "1" * 40,
            "cluster": "apps",
            "organization": "Example-Org",
            "inputs": case.folder / "inputs",
            "tenant-chart": "t.tgz",
            "store-chart": "s.tgz",
            "helm": HELM,
            "out": case.out,
        }.items()
    ]
    assert tenants.main(args) == 2
    assert capsys.readouterr().err == "tenants: stopped by TypeError\n"


def test_helm_gets_a_home_of_its_own_and_no_more(case):
    stand_in = case.folder / "helm"
    log = case.folder / "env.log"
    stand_in.write_text(f'#!/bin/sh\nenv >>"{log}"\nexec "{HELM}" "$@"\n')
    stand_in.chmod(0o755)
    done = case.run(helm=stand_in)
    assert done.returncode == 0, done.stderr
    seen = dict(line.split("=", 1) for line in log.read_text().splitlines() if "=" in line)
    assert seen["HOME"] != os.environ["HOME"]
    assert seen["HELM_CONFIG_HOME"].startswith(seen["HOME"])
    # sh adds PWD and friends itself.
    ours = {"PATH", "HOME", "HELM_CACHE_HOME", "HELM_CONFIG_HOME", "HELM_DATA_HOME"}
    assert set(seen) - ours <= {"PWD", "SHLVL", "_", "OLDPWD"}


def test_a_write_that_fails_leaves_nothing(tmp_path):
    with pytest.raises(OSError):
        tenants.write({"a": "x", "a/b": "y"}, tmp_path / "out")
    assert list(tmp_path.iterdir()) == []
