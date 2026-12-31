"""The generator of tenants, `policy/generate/tenants.py`.

The charts are small stand-ins (fixtures/tenants/pass-run/charts). The golden folder holds the whole
output; write it again with: python -c 'import test_tenants as t; t.write_golden()' in tests/.
Whether deploy accepts the output of the real charts cannot be judged here.
"""

import json
import os
import re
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
        assert message and message in done.stderr, done.stderr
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
    case.refused("values files without a managed entry of this cluster: 1")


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


TWICE = "a key that the schema does not know"
FORM = "not in the form of the schema"
ENUM = "not one of the allowed values"


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("mode: watch", "mode: watched", f"blog.yaml.mode: {ENUM}"),
        ("name: blog", "name: ../blog", f"blog.yaml.name: {FORM}"),
        ("name: blog", 'name: "blog\\n"', f"blog.yaml.name: {FORM}"),
        ("name: blog", "name: argocd", "blog.yaml.name: a value that the schema refuses"),
        ("name: blog", "name: other", "name is not the file's name"),
        ("repository: blog", "repository: ..", f"blog.yaml.repository: {FORM}"),
        ("repository: blog", "repository: a/b", f"blog.yaml.repository: {FORM}"),
        ("repository: blog", "repository: shop_app", "name the same repository"),
        ("profile: production", "profile: 1", f"blog.yaml.profile: {ENUM}"),
        ("profile: production", "owner: someone", "blog.yaml: profile is missing"),
        ("mode: watch", "mode: watch\nowner: someone", f"blog.yaml: {TWICE}"),
        ("cluster: apps", "cluster: test", f"dev.cluster: {ENUM}"),
        (
            "[weblog, weblog-data]",
            "[weblog, kube-system]",
            "namespaces[1]: a value that the schema refuses",
        ),
        ("[weblog, weblog-data]", "[weblog, weblog]", "namespaces: an item is there twice"),
        ("[weblog, weblog-data]", "[]", "namespaces: too few items"),
        ("[weblog, weblog-data]", '["web/log"]', f"namespaces[0]: {FORM}"),
        ("  dev:\n", "  test:\n", f"blog.yaml.environments: {TWICE}"),
        ("accept_own_signer: true", "allow_images: [postgres]", f"allow_images[0]: {FORM}"),
    ],
)
def test_one_bad_entry_stops_the_whole_run(case, old, new, message):
    case.edit("registry/projects/blog.yaml", old, new)
    case.refused(message)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('"minItems": 1', '"maxItems": 9', "maxItems, which this check does not know"),
        ('"not": { "enum"', '"not": { "enumm"', "enumm, which this check does not know"),
        ('"additionalProperties": false', '"additionalProperties": true', "additionalProperties"),
    ],
)
def test_the_schema_is_checked_before_any_entry(case, old, new, message):
    case.edit("registry/project.schema.json", old, new)
    case.write("registry/projects/blog.yaml", "not: read\n")
    case.refused(message)


SCHEMA = json.loads((FIXTURES / "registry" / "project.schema.json").read_text())


@pytest.mark.parametrize(
    ("schema", "message"),
    [
        ({"maxLength": 1}, "maxLength, which"),
        ({"not": {"format": "x"}}, "format, which"),
        ({"properties": {"a": {"oneOf": []}}}, "oneOf, which"),
        ({"$defs": {"a": {"items": {"anyOf": []}}}}, "anyOf, which"),
        ({"items": [{}]}, "not an object"),
        ({"additionalProperties": {}}, "additionalProperties that is not false"),
        ({"properties": {"a": {"additionalProperties": True}}}, "that is not false"),
        ({"type": "integer"}, "a type that this check does not know"),
        ({"type": ["string"]}, "a type that this check does not know"),
        ({"$ref": "#/$defs/none"}, "a $ref that it does not hold"),
    ],
)
def test_a_schema_that_this_check_cannot_judge(schema, message):
    with pytest.raises(tenants.PlanError, match=re.escape(message)):
        tenants.check_schema(schema, schema)


def test_the_registrys_own_schema_is_one_the_check_can_judge():
    tenants.check_schema(SCHEMA, SCHEMA)


NAME = SCHEMA["properties"]["name"]


@pytest.mark.parametrize(
    ("value", "schema", "message"),
    [
        ("blog\n", NAME, FORM),
        ("Blog", NAME, FORM),
        ("argocd", NAME, "a value that the schema refuses"),
        ("default", NAME, "a value that the schema refuses"),
        ("platform", NAME, "a value that the schema refuses"),
        ("root", NAME, "a value that the schema refuses"),
        (1, NAME, "not of the type string"),
        ("true", {"type": "boolean"}, "not of the type boolean"),
        (1, {"type": "boolean"}, "not of the type boolean"),
        ({}, {"type": "array"}, "not of the type array"),
        ([], {"type": "object"}, "not of the type object"),
        ("x", {"const": "openbao"}, "not openbao"),
        ({}, {"minProperties": 1}, "too few keys"),
    ],
)
def test_what_validate_refuses(value, schema, message):
    with pytest.raises(tenants.PlanError, match=re.escape(message)):
        tenants.validate(value, schema, SCHEMA, "here")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("[weblog, weblog-data]", "[weblog, billing-qa]"),
        ("[weblog, weblog-data]", "[shop-dev-db]"),
        (
            "environments:\n",
            "environments:\n  qa:\n    cluster: apps\n    namespaces: [weblog]\n",
        ),
    ],
)
def test_a_namespace_named_twice_in_one_cluster(case, old, new):
    case.edit("registry/projects/blog.yaml", old, new)
    case.refused("is named twice in the cluster apps")


def test_the_same_namespace_in_two_clusters(case):
    case.edit(
        "registry/projects/blog.yaml",
        "environments:\n",
        "environments:\n  prod:\n    cluster: prod\n    namespaces: [weblog]\n",
    )
    done = case.run()
    assert done.returncode == 0, done.stderr


NOT_INPUTS = "--inputs holds more than platform.yaml, openbao.yaml, openbao-ca.crt and tenants/"


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("registry/projects/note.txt", "projects/'note.txt': not a file <name>.yaml"),
        ("inputs/tenants/..yaml", NOT_INPUTS),
        ("inputs/tenants/notes.txt", NOT_INPUTS),
        ("inputs/tenants/more/shop-qa.yaml", NOT_INPUTS),
        ("inputs/notes.txt", NOT_INPUTS),
        ("inputs/more/a.yaml", NOT_INPUTS),
        ("inputs/openbao.yaml/a", NOT_INPUTS),
    ],
)
def test_another_file_is_refused(case, path, message):
    case.write(path, "a: 1\n")
    case.refused(message)


def test_the_file_of_openbao_may_be_there(case):
    case.write("inputs/openbao.yaml", "not read: [\n")
    done = case.run()
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("registry/projects/blog.yaml", "--registry holds a link"),
        ("registry/projects", "--registry holds a link"),
        ("registry", "--registry is not a folder"),
        ("inputs/platform.yaml", "--inputs holds a link"),
        ("inputs/tenants/shop-dev.yaml", "--inputs holds a link"),
        ("inputs/openbao-ca.crt", "--inputs holds a link"),
        ("inputs/tenants", "--inputs holds a link"),
        ("inputs", "--inputs is not a folder"),
    ],
)
def test_a_link_is_refused(case, path, message):
    moved = case.folder / "moved"
    (case.folder / path).rename(moved)
    (case.folder / path).symlink_to(moved)
    case.refused(message)


CA = (FIXTURES / "inputs" / "openbao-ca.crt").read_text()
NOT_CA = "openbao-ca.crt is not only certificates of a CA in PEM form, of 64 KiB together"
# A certificate that is no CA's, made with openssl for this test; its key is gone.
LEAF = """\
-----BEGIN CERTIFICATE-----
MIIBeTCCAR6gAwIBAgIURTWMLBfr3tgYL2xY9MDAL1c8MqAwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHbWFkZS11cDAgFw0yNjEyMzEwMDI2MjNaGA8yMTI2MTIwNzAw
MjYyM1owEjEQMA4GA1UEAwwHbWFkZS11cDBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABCbbtwPWfvgeRfDuX9/44M3eUFHhgtjgvylLmFuvmrz/CCP5dtU7KsBygxxv
H8Ejk6KcRd0c1BKsoLtSUTaR9N6jUDBOMB0GA1UdDgQWBBSJ88vDo2XYPHPgEQCg
ov60qaLL1TAfBgNVHSMEGDAWgBSJ88vDo2XYPHPgEQCgov60qaLL1TAMBgNVHRMB
Af8EAjAAMAoGCCqGSM49BAMCA0kAMEYCIQDYang+cQ97vVakV/eb+6kKh2DnD7MA
phEL70JwAPCyNAIhANzIBcewa7D5sv0qmFOcNALyS+Uu8R9xbzYK3leSC9ro
-----END CERTIFICATE-----
"""


@pytest.mark.parametrize(
    "text",
    [
        CA.replace(CA.split("\n")[1], "aHVudGVyMg=="),
        "-----BEGIN CERTIFICATE-----\naHVudGVyMg==\n-----END CERTIFICATE-----\n",
        CA + "-----BEGIN CERTIFICATE-----\naHVudGVyMg==\n-----END CERTIFICATE-----\n",
        LEAF,
        CA + LEAF,
        CA * 200,
    ],
    ids=[
        "a broken one",
        "no certificate",
        "a second that is none",
        "no CA",
        "a second no CA",
        "too large",
    ],
)
def test_the_ca_is_real(case, text):
    case.write("inputs/openbao-ca.crt", text)
    case.refused(NOT_CA)


def test_every_namespace_of_a_tenant_gets_the_ca(case):
    case.write("inputs/openbao-ca.crt", CA + CA)
    done = case.run()
    assert done.returncode == 0, done.stderr
    found = {
        yaml.safe_load(text)["metadata"]["namespace"]: yaml.safe_load(text)["data"]["ca.crt"]
        for path, text in case.files().items()
        if "/configmap-openbao-ca" in path
    }
    assert found == {"shop-dev": CA + CA, "shop-dev-db": CA + CA}
    assert "CERTIFICATE" not in done.stdout


def test_a_tenant_needs_the_ca(case):
    (case.folder / "inputs" / "openbao-ca.crt").unlink()
    case.refused("--inputs has no openbao-ca.crt, which the store of a tenant needs")


def test_without_a_tenant_no_ca_is_needed(case):
    (case.folder / "inputs" / "openbao-ca.crt").unlink()
    (case.folder / "inputs" / "tenants" / "shop-dev.yaml").unlink()
    done = case.run()
    assert done.returncode == 0, done.stderr


KEY = "-----BEGIN PRIVATE KEY-----\nTUFSS0NB\n-----END PRIVATE KEY-----\n"


@pytest.mark.parametrize(
    "text",
    [
        "",
        KEY,
        CA + KEY,
        KEY + CA,
        "MARKCA\n" + CA,
        CA + "MARKCA\n",
        CA + "\n",
        CA.replace("\n", "\r\n"),
        CA.replace("MII", "MI I", 1),
        CA.replace("CERTIFICATE", "TRUSTED CERTIFICATE"),
        "\u00e9" + CA,
    ],
)
def test_a_ca_file_that_is_not_only_certificates(case, text):
    (case.folder / "inputs" / "openbao-ca.crt").write_bytes(text.encode())
    case.refused(NOT_CA)


@pytest.mark.parametrize(
    ("option", "value", "message"),
    [
        ("registry_commit", "main", "--registry-commit is a commit"),
        ("pipelines_commit", "A" * 40, "--pipelines-commit is a commit"),
        ("cluster", "test", "--cluster is one of apps, prod"),
        ("organization", "a/b", "--organization is a GitHub organization's name"),
    ],
)
def test_an_option_of_another_form(case, option, value, message):
    done = case.run(**{option: value})
    assert done.returncode == 2 and message in done.stderr, done.stderr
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
    "MARKCA",
    "MARKFILE",
    "markfile",
)
FAILS = "{{ fail (toJson .Values) }}\n"
NOT_YAML = "a: {{ toJson .Values }}: [\n"
CA_FILE = "inputs/openbao-ca.crt"
BAD = "charts/tenant/templates/bad.yaml"
AT_PLATFORM = "platform.yaml cannot be read as one YAML document"
AT_VALUES = "tenants/shop-dev.yaml cannot be read as one YAML document"
REFUSED = "helm refused the tenant shop-dev"
# stage: (file, text to replace or None for a new file, new text, the message)
LEAKS = {
    "platform.yaml is no YAML": ("inputs/platform.yaml", "approvers:", "approvers: [", AT_PLATFORM),
    "platform.yaml form": (
        "inputs/platform.yaml",
        "signing_keys:",
        "signing_keys: {}\nx:",
        "signing_keys is not a list of key IDs",
    ),
    "a repeated key": (
        "inputs/platform.yaml",
        "approvers:",
        "MARKEXTRA: 1\nMARKEXTRA:",
        AT_PLATFORM,
    ),
    "values are no YAML": ("inputs/tenants/shop-dev.yaml", "sync: {", "sync: {[", AT_VALUES),
    "a key that is not known": (
        "inputs/tenants/shop-dev.yaml",
        "sync:",
        "MARKEXTRA:",
        "a key that platform/tenant.example.yaml does not have",
    ),
    "values form": (
        "inputs/tenants/shop-dev.yaml",
        "database: true",
        "database: MARKEXTRA",
        "database is not true or false",
    ),
    "environment": (
        "inputs/tenants/shop-dev.yaml",
        "environment: dev",
        "environment: MARKEXTRA",
        "environment is not dev",
    ),
    "the CA is not one": (CA_FILE, None, "MARKCA\n", NOT_CA),
    "a values file without an entry": (
        "inputs/tenants/markfile.yaml",
        None,
        "a: MARKFILE\n",
        "without a managed entry of this cluster: 1",
    ),
    "another file of tenants": ("inputs/tenants/MARKFILE.yaml", None, "a: 1\n", NOT_INPUTS),
    "a folder in tenants": ("inputs/tenants/MARKFILE/a.yaml", None, "a: 1\n", NOT_INPUTS),
    "another file": ("inputs/MARKFILE", None, "a: 1\n", NOT_INPUTS),
    "another folder": ("inputs/MARKFILE/MARKFILE", None, "a: 1\n", NOT_INPUTS),
    "the tenant chart fails": (BAD, None, FAILS, REFUSED),
    "the chart makes what helm cannot read": (BAD, None, NOT_YAML, REFUSED),
    "a Secret with the values": (
        BAD,
        None,
        "apiVersion: v1\nkind: Secret\nmetadata: {name: x}\nstringData: {{ toJson .Values }}\n",
        "made a Secret",
    ),
    "a value as a name": (
        BAD,
        None,
        thing("ConfigMap", name="{{ .Values.deployer.name | quote }}"),
        "no file can have",
    ),
    "a value as a kind": (
        BAD,
        None,
        thing("{{ .Values.drift.name | quote }}"),
        "a kind that a tenant may not have",
    ),
    "the store chart fails": (
        "charts/secret-store/templates/bad.yaml",
        None,
        FAILS,
        "helm refused the store of shop-dev",
    ),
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
    path, old, new, message = LEAKS[stage]
    if old is None:
        case.write(path, new)
    else:
        case.edit(path, old, new)
    done = case.run()
    assert done.returncode == 2 and not case.out.exists()
    said = done.stdout + done.stderr
    assert not [marker for marker in [*MARKERS, CA.split("\n")[1][:16]] if marker in said], said
    assert message in said, said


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
