#!/usr/bin/env python3
"""Make the tenants and the image rules of one cluster from the registry of projects.

Usage: tenants.py --registry DIR --registry-commit HEX40 --pipelines-commit HEX40
       --cluster apps|prod --organization ORG --inputs DIR --tenant-chart FILE.tgz
       --store-chart FILE.tgz [--helm PATH] --out DIR

--out must not exist. docs/tenants.md says what is written there. No network.
The values of --inputs are private: no message holds one.

Exit codes: 0 written, 2 refused: one line on stderr and nothing written.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "scripts"), str(Path(__file__).resolve().parent)]
import admission_policy  # noqa: E402
import gate_planner  # noqa: E402
from gate_planner import PlanError, need  # noqa: E402

CLUSTERS = ("apps", "prod")
COMMIT = "[0-9a-f]{40}"
ORGANIZATION = "[A-Za-z0-9][A-Za-z0-9-]{0,38}"
LABEL_FILE = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?\.yaml"
OBJECT_NAME = "[a-z0-9]([a-z0-9.:-]*[a-z0-9])?"
STORE_SINCE = (1, 1, 0)
INPUT_FILES = ("platform.yaml", "openbao.yaml", "openbao-ca.crt")
NOT_INPUTS = (
    "--inputs holds more than platform.yaml, openbao.yaml, openbao-ca.crt and tenants/"
    " with <namespace>.yaml files"
)
CERTIFICATES = (
    r"(-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----(\n|\Z))+"
)
CA_MOST = 65536
# Every kind the two charts may make. A Secret or a cluster-wide kind is none of them.
ARGO_KINDS = {("argoproj.io/v1alpha1", "AppProject"), ("argoproj.io/v1alpha1", "Application")}
TENANT_KINDS = ARGO_KINDS | {
    ("v1", "Namespace"),
    ("v1", "ConfigMap"),
    ("v1", "LimitRange"),
    ("v1", "ResourceQuota"),
    ("v1", "ServiceAccount"),
    ("networking.k8s.io/v1", "NetworkPolicy"),
    ("rbac.authorization.k8s.io/v1", "Role"),
    ("rbac.authorization.k8s.io/v1", "RoleBinding"),
}
STORE_KINDS = {
    ("v1", "ServiceAccount"),
    ("external-secrets.io/v1", "SecretStore"),
    ("rbac.authorization.k8s.io/v1", "Role"),
    ("rbac.authorization.k8s.io/v1", "RoleBinding"),
}
HOOKS = ("helm.sh/hook", "argocd.argoproj.io/hook")
# What a database namespace gets: the chart asks for both as soon as it makes the projects.
DB_DEFAULTS = {
    "dbQuota": {"hard": {"pods": "5"}},
    "dbLimitRange": {
        "container": {
            "default": {"memory": "512Mi"},
            "defaultRequest": {"cpu": "50m", "memory": "128Mi"},
            "max": {"memory": "1Gi"},
            "min": {"cpu": "50m", "memory": "64Mi"},
        }
    },
}
TENANT_KEYS = {"environment", "app", "sync", "database", "deployer", "drift"}
APP_KEYS = {"repo_url": str, "revision": str, "path": str, "value_files": list, "keys": list}
# The parts of JSON Schema that project.schema.json uses. Another one is refused, not skipped.
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool}
SCHEMA_WORDS = set(
    "$schema $defs $ref title description type required additionalProperties properties "
    "pattern not enum const items minItems minProperties uniqueItems".split()
)


def check_schema(schema: object, root: dict) -> None:
    """Refuse, at any depth, what validate cannot judge: it would let an entry pass."""
    need(isinstance(schema, dict), "the schema holds a schema that is not an object")
    unknown = sorted(set(schema) - SCHEMA_WORDS)
    need(not unknown, f"the schema uses {', '.join(unknown)}, which this check does not know")
    need(
        schema.get("additionalProperties", False) is False,
        "the schema has additionalProperties that is not false",
    )
    if "type" in schema:
        need(
            isinstance(schema["type"], str) and schema["type"] in TYPES,
            "the schema has a type that this check does not know",
        )
    if "$ref" in schema:
        need(
            schema["$ref"] in [f"#/$defs/{name}" for name in root.get("$defs", {})],
            "the schema has a $ref that it does not hold",
        )
    below = [*schema.get("properties", {}).values(), *schema.get("$defs", {}).values()]
    below += [schema[word] for word in ("not", "items") if word in schema]
    for one in below:
        check_schema(one, root)


def validate(value: object, schema: dict, root: dict, where: str) -> None:
    """Refuse a value that the schema, which check_schema took, does not allow."""
    if "$ref" in schema:
        name = schema["$ref"].removeprefix("#/$defs/")
        validate(value, root["$defs"][name], root, where)
    if "type" in schema:
        kind = schema["type"]
        need(isinstance(value, TYPES[kind]), f"{where}: not of the type {kind}")
    if "const" in schema:
        need(value == schema["const"], f"{where}: not {schema['const']}")
    if "enum" in schema:
        need(value in schema["enum"], f"{where}: not one of the allowed values")
    if "pattern" in schema and isinstance(value, str):
        # JSON Schema's $ is the very end; Python's also matches before a last newline.
        pattern = re.sub(r"\$$", r"\\Z", schema["pattern"])
        need(re.search(pattern, value) is not None, f"{where}: not in the form of the schema")
    if "not" in schema:
        try:
            validate(value, schema["not"], root, where)
        except PlanError:
            pass
        else:
            raise PlanError(f"{where}: a value that the schema refuses")
    if isinstance(value, dict):
        for key in schema.get("required", []):
            need(key in value, f"{where}: {key} is missing")
        known = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            need(set(value) <= set(known), f"{where}: a key that the schema does not know")
        need(len(value) >= schema.get("minProperties", 0), f"{where}: too few keys")
        for key in sorted(set(value) & set(known)):
            validate(value[key], known[key], root, f"{where}.{key}")
    if isinstance(value, list):
        need(len(value) >= schema.get("minItems", 0), f"{where}: too few items")
        if schema.get("uniqueItems"):
            unique = {json.dumps(one, sort_keys=True) for one in value}
            need(len(unique) == len(value), f"{where}: an item is there twice")
        for number, one in enumerate(value):
            validate(one, schema.get("items", {}), root, f"{where}[{number}]")


def no_links(folder: Path, what: str) -> None:
    need(folder.is_dir() and not folder.is_symlink(), f"{what} is not a folder")
    for path in folder.rglob("*"):
        need(
            not path.is_symlink() and (path.is_file() or path.is_dir()),
            f"{what} holds a link or a special file",
        )


def load_registry(folder: Path) -> list[dict]:
    """Every entry, each one checked against the schema before any is used."""
    no_links(folder, "--registry")
    try:
        schema = json.loads((folder / "project.schema.json").read_text(encoding="utf-8"))
    except ValueError as error:
        raise PlanError("project.schema.json is not JSON") from error
    check_schema(schema, schema)
    projects = folder / "projects"
    need(projects.is_dir(), "--registry has no folder projects")
    entries = []
    for path in sorted(projects.iterdir()):
        need(
            path.is_file() and re.fullmatch(LABEL_FILE, path.name),
            f"projects/{path.name!r}: not a file <name>.yaml",
        )
        entry = gate_planner.read_yaml(path)
        validate(entry, schema, schema, f"projects/{path.name}")
        need(entry["name"] == path.stem, f"projects/{path.name}: name is not the file's name")
        entries.append(entry)
    repositories = [entry["repository"].lower() for entry in entries]
    # The names of the image rules are made from the repository: two entries would share them.
    need(len(set(repositories)) == len(repositories), "two projects name the same repository")
    taken = set()
    for entry in entries:
        for found in entry["environments"].values():
            for namespace in found["namespaces"]:
                place = (found["cluster"], namespace)
                need(
                    place not in taken,
                    f"the namespace {namespace} is named twice in the cluster {found['cluster']}",
                )
                taken.add(place)
    return entries


def private_yaml(path: Path, what: str) -> dict:
    """A file of --inputs. The reader's own message would quote the file, so it is not kept."""
    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=gate_planner.StrictLoader)
    except Exception:
        raise PlanError(f"{what} cannot be read as one YAML document") from None
    need(isinstance(data, dict), f"{what} is not a mapping")
    return data


def input_files(folder: Path) -> dict[str, Path]:
    """The files of --inputs by their path in it. Nothing else may be there; no name is said."""
    need(folder.is_dir() and not folder.is_symlink(), "--inputs is not a folder")
    found = {}

    def take(path: Path, name: str, allowed: bool) -> None:
        need(not path.is_symlink(), "--inputs holds a link")
        need(allowed and path.is_file(), NOT_INPUTS)
        found[name] = path

    for path in sorted(folder.iterdir()):
        if path.name == "tenants" and path.is_dir() and not path.is_symlink():
            for one in sorted(path.iterdir()):
                take(one, f"tenants/{one.name}", bool(re.fullmatch(LABEL_FILE, one.name)))
        else:
            take(path, path.name, path.name in INPUT_FILES)
    return found


def read_ca(path: Path) -> str:
    """Certificates in PEM form and nothing else. The text is never said."""
    try:
        text = path.read_bytes().decode("ascii")
    except (OSError, UnicodeDecodeError):
        text = ""
    need(
        len(text) <= CA_MOST and re.fullmatch(CERTIFICATES, text) and certifies(text),
        "openbao-ca.crt is not only certificates of a CA in PEM form, of 64 KiB together",
    )
    return text


def certifies(text: str) -> bool:
    """Whether every block is a certificate, and a CA's."""
    store = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        for block in text.split("-----END CERTIFICATE-----")[:-1]:
            store.load_verify_locations(cadata=f"{block}-----END CERTIFICATE-----\n")
    except (ssl.SSLError, ValueError):
        return False
    held = store.cert_store_stats()
    return held["x509"] > 0 and held["x509"] == held["x509_ca"]


def load_inputs(folder: Path) -> tuple[dict, str | None, dict[str, Path]]:
    """platform.yaml, OpenBao's CA when it is there, and each tenant's file by its namespace."""
    files = input_files(folder)
    need("platform.yaml" in files, "--inputs has no platform.yaml")
    ca = read_ca(files["openbao-ca.crt"]) if "openbao-ca.crt" in files else None
    platform = private_yaml(folder / "platform.yaml", "platform.yaml")
    need(
        isinstance(platform.get("repo_url"), str) and platform["repo_url"],
        "platform.yaml: repo_url is not an address",
    )
    keys = platform.get("signing_keys")
    need(
        isinstance(keys, list) and keys and all(isinstance(key, str) for key in keys),
        "platform.yaml: signing_keys is not a list of key IDs",
    )
    tenants = {path.stem: path for name, path in files.items() if name.startswith("tenants/")}
    return platform, ca, tenants


def tenant_values(path: Path, name: str, environment: str, platform: dict) -> dict:
    """One tenant's values for the chart tenant."""
    where = f"tenants/{name}-{environment}.yaml"
    data = private_yaml(path, where)
    need(
        set(data) <= TENANT_KEYS, f"{where}: a key that platform/tenant.example.yaml does not have"
    )
    need(data.get("environment") == environment, f"{where}: environment is not {environment}")
    app = data.get("app")
    need(isinstance(app, dict) and set(app) == set(APP_KEYS), f"{where}: app has other keys")
    for key, kind in APP_KEYS.items():
        need(isinstance(app[key], kind), f"{where}: app.{key} is not in its form")
    need(isinstance(data.get("database"), bool), f"{where}: database is not true or false")
    need(isinstance(data.get("deployer"), str) and data["deployer"], f"{where}: no deployer")
    need(isinstance(data.get("drift", ""), str), f"{where}: drift is not in its form")
    return {
        "release": name,
        "environment": environment,
        "database": {"inCluster": data["database"]},
        "deployer": {"name": data["deployer"]},
        "drift": {"name": data.get("drift", "")},
        "argocd": {
            "enabled": True,
            "platform": {"repoURL": platform["repo_url"], "keys": platform["signing_keys"]},
            "app": {
                "repoURL": app["repo_url"],
                "revision": app["revision"],
                "path": app["path"],
                "valueFiles": app["value_files"],
                "keys": app["keys"],
            },
        },
    }


class Helm:
    """helm with an empty home of its own. What it says is not shown: it can quote a value."""

    def __init__(self, program: str, home: Path):
        found = shutil.which(program)
        need(found is not None, "helm is not found")
        self.program, self.home = str(Path(found).resolve()), home
        self.env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(home)}
        for name in ("CACHE", "CONFIG", "DATA"):
            self.env[f"HELM_{name}_HOME"] = str(home / name.lower())

    def run(self, what: str, *args: str) -> str:
        done = subprocess.run(
            [self.program, *args],
            capture_output=True,
            env=self.env,
            cwd=self.home,
            timeout=120,
        )
        need(done.returncode == 0, f"helm refused {what}")
        return done.stdout.decode("utf-8")

    def chart(self, archive: Path, name: str) -> tuple[int, ...]:
        """The version of the chart in the archive."""
        need(archive.is_file(), f"the chart {name} is not a file")
        data = yaml.safe_load(self.run(f"the chart {name}", "show", "chart", str(archive)))
        need(data.get("name") == name, f"the archive given for {name} holds another chart")
        version = re.match(r"(\d+)\.(\d+)\.(\d+)", str(data.get("version")))
        need(version is not None, f"the chart {name} has no version")
        return tuple(map(int, version.groups()))

    def template(
        self, what: str, release: str, archive: Path, namespace: str, values: dict
    ) -> list[dict]:
        given = self.home / "values.json"
        given.write_text(json.dumps(values), encoding="utf-8")
        text = self.run(what, "template", release, str(archive), "-n", namespace, "-f", str(given))
        try:
            documents = yaml.load_all(text, Loader=gate_planner.StrictLoader)
            found = [one for one in documents if one is not None]
        except yaml.YAMLError:
            raise PlanError(f"{what}: the chart's output is not YAML") from None
        return found


def checked(what: str, document: object, kinds: set, namespaces: list[str], home: str) -> str:
    """Refuse an object of a chart that a tenant may not have. Returns its file name.

    home is the namespace that the file name does not carry. No message quotes the object.
    """
    metadata = document.get("metadata") if isinstance(document, dict) else None
    need(isinstance(metadata, dict), f"{what}: the chart made something that is not an object")
    kind = (str(document.get("apiVersion")), str(document.get("kind")))
    need(kind[1] != "Secret", f"{what}: the chart made a Secret")
    need(kind in kinds, f"{what}: the chart made a kind that a tenant may not have")
    notes = metadata.get("annotations") or {}
    need(not any(hook in notes for hook in HOOKS), f"{what}: the chart made a hook")
    name, namespace = metadata.get("name"), metadata.get("namespace")
    need(
        isinstance(name, str) and re.fullmatch(OBJECT_NAME, name) and ".." not in name,
        f"{what}: the chart made an object with a name that no file can have",
    )
    if kind == ("v1", "Namespace"):
        inside = namespace is None and name in namespaces
    elif kind in ARGO_KINDS:
        inside = namespace == "argocd"
    else:
        inside = namespace in namespaces
    need(inside, f"{what}: the chart made an object outside the tenant's namespaces")
    other = "" if kind in ARGO_KINDS or namespace in (None, home) else f".{namespace}"
    return f"{kind[1].lower()}-{name.replace(':', '_')}{other}.yaml"


def put(files: dict, path: str, content: object) -> None:
    need(path not in files, f"{path}: two objects would have this file")
    # JSON is YAML, and no reader takes one of its strings for a number or a truth value.
    files[path] = json.dumps(content, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def image_rules(entry: dict, environment: str, organization: str) -> dict[str, str]:
    found = entry["environments"][environment]
    managed = entry["mode"] == "managed"
    mode = found["image_rules"] if managed else "audit"
    return admission_policy.render(
        entry["profile"],
        f"{organization}/{entry['repository']}",
        entry.get("accept_own_signer", False),
        environment,
        found["namespaces"],
        mode=mode,
        unreachable="refuse" if mode == "enforce" else None,
        only=True,
        below=[f"ghcr.io/{organization.lower()}/{entry['repository'].lower()}/"],
        images=entry.get("allow_images", []),
    )


def generate(args: argparse.Namespace, helm: Helm) -> tuple[dict[str, str], list[str]]:
    """Every file (path to text) and what to say."""
    entries = load_registry(args.registry)
    platform, ca, given = load_inputs(args.inputs)
    helm.chart(args.tenant_chart, "tenant")
    need(
        helm.chart(args.store_chart, "secret-store") >= STORE_SINCE,
        "the chart secret-store is older than 1.1.0",
    )
    files = {
        "made-from": f"pipelines: {args.pipelines_commit}\ninfra: {args.registry_commit}\n",
    }
    said, services, tenants, rules = [], {}, 0, 0
    for entry in entries:
        name, managed = entry["name"], entry["mode"] == "managed"
        for environment, found in sorted(entry["environments"].items()):
            if found["cluster"] != args.cluster:
                continue
            tenant, namespaces = f"{name}-{environment}", found["namespaces"]
            if managed:
                need(
                    "image_rules" in found and "secret_store" in found,
                    f"{tenant}: a managed environment needs image_rules and secret_store",
                )
                allowed = ([tenant], [tenant, f"{tenant}-db"])
                need(
                    sorted(namespaces) in allowed,
                    f"project {name}: the namespaces of {environment} are not {tenant}"
                    f" (with a database also {tenant}-db)",
                )
            for file, text in sorted(image_rules(entry, environment, args.organization).items()):
                files[f"image-rules/{tenant}/{file}"] = text
            rules += 1
            said.append(f"project {name} ({entry['mode']}): {' '.join(sorted(namespaces))}")
            if not managed:
                continue
            path = given.pop(tenant, None)
            if path is None:
                said.append(f"waits for its values: {tenant}")
                continue
            values = tenant_values(path, name, environment, platform)
            database = values["database"]["inCluster"]
            own = [tenant, f"{tenant}-db"] if database else [tenant]
            need(
                sorted(namespaces) == own,
                f"project {name}: database in the values of {tenant} and the namespaces of the"
                " entry do not agree",
            )
            what = f"the tenant {tenant}"
            need(
                ca is not None, "--inputs has no openbao-ca.crt, which the store of a tenant needs"
            )
            values = {**DB_DEFAULTS, **values, "openbaoCA": ca}
            made = helm.template(what, name, args.tenant_chart, "argocd", values)
            for document in made:
                file = checked(what, document, TENANT_KINDS, own, tenant)
                folder = "root" if document["apiVersion"].startswith("argoproj") else None
                put(files, f"{folder or f'tenants/{tenant}'}/{file}", document)
            for namespace in own:
                what = f"the store of {namespace}"
                store = {
                    "kind": "openbao",
                    "openbao": {"role": f"app-{namespace}"},
                    "operator": {"tokenRole": True},
                }
                for document in helm.template(
                    what, "secret-store", args.store_chart, namespace, store
                ):
                    # The chart is applied with -n, so its objects name no namespace.
                    if isinstance(document, dict) and isinstance(document.get("metadata"), dict):
                        document["metadata"].setdefault("namespace", namespace)
                    file = checked(what, document, STORE_KINDS, [namespace], tenant)
                    put(files, f"tenants/{tenant}/{file}", document)
            services.setdefault((name, database), []).append(environment)
            tenants += 1
    # Their names come from --inputs, so only their number is said.
    need(not given, f"values files without a managed entry of this cluster: {len(given)}")
    put(
        files,
        "openbao/projects.yaml",
        {
            "services": [
                {"name": name, "environments": sorted(environments), "database": database}
                for (name, database), environments in sorted(services.items())
            ]
        },
    )
    said.append(f"written: {tenants} tenants, image rules of {rules} environments")
    return files, said


def write(files: dict[str, str], out: Path) -> None:
    """All or nothing: into a folder beside out, then renamed."""
    work = Path(tempfile.mkdtemp(prefix=".tenants-", dir=out.parent))
    try:
        for folder in ("root", "tenants"):
            (work / folder).mkdir()
        for path, text in files.items():
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_text(text, encoding="utf-8")
        work.rename(out)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="tenants.py", allow_abbrev=False)
    for option in ("--registry", "--inputs", "--tenant-chart", "--store-chart", "--out"):
        parser.add_argument(option, required=True, type=Path)
    for option in ("--registry-commit", "--pipelines-commit", "--cluster", "--organization"):
        parser.add_argument(option, required=True)
    parser.add_argument("--helm", default="helm")
    args = parser.parse_args(argv)
    try:
        for option in ("registry_commit", "pipelines_commit"):
            need(
                re.fullmatch(COMMIT, getattr(args, option)),
                f"--{option.replace('_', '-')} is a commit: 40 hex digits",
            )
        need(args.cluster in CLUSTERS, f"--cluster is one of {', '.join(CLUSTERS)}")
        need(
            re.fullmatch(ORGANIZATION, args.organization),
            "--organization is a GitHub organization's name",
        )
        need(not os.path.lexists(args.out), "--out exists already")
        args.tenant_chart = args.tenant_chart.resolve()
        args.store_chart = args.store_chart.resolve()
        with tempfile.TemporaryDirectory() as home:
            files, said = generate(args, Helm(args.helm, Path(home)))
        write(files, args.out)
    except (PlanError, OSError) as error:
        print(f"tenants: {gate_planner.clean(error)}", file=sys.stderr)
        return 2
    except Exception as error:  # a traceback could quote a private value
        print(f"tenants: stopped by {type(error).__name__}", file=sys.stderr)
        return 2
    print("\n".join(said))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
