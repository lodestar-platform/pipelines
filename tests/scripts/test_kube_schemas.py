"""kube_schemas.py: schemas from pinned sources only, strict and reproducible; the CRD fetch.

The cache is keyed by sha256: a present, matching file is kept, a missing one is fetched and
verified against the pinned sha256, and a mismatch is refused and never cached.
"""

from __future__ import annotations

import hashlib
import http.client
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
from pathlib import Path
from types import ModuleType

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "kubeconform.sh"
GENERATOR = ROOT / "scripts" / "ci" / "kube_schemas.py"
BASH: str = shutil.which("bash") or "/usr/bin/bash"
TEXT = SCRIPT.read_text(encoding="utf-8")


def _kubeconform_args() -> list[str]:
    """The script's own KUBECONFORM_ARGS array, evaluated by bash (no copy of it lives here)."""
    block = re.search(r"^KUBECONFORM_ARGS=\(\n.*?^\)$", TEXT, re.MULTILINE | re.DOTALL)
    assert block, "kubeconform.sh no longer defines KUBECONFORM_ARGS"
    program = (
        "SCHEMAS=/schemas CHART=/chart KUBERNETES_VERSION=1.0.0\n"
        f'{block[0]}\nprintf "%s\\n" "${{KUBECONFORM_ARGS[@]}}"'
    )
    out = subprocess.run([BASH, "-c", program], capture_output=True, text=True, check=True)
    return out.stdout.splitlines()


def test_the_kubeconform_command_reads_only_local_schema_locations() -> None:
    args = _kubeconform_args()
    locations = [args[i + 1] for i, a in enumerate(args) if a == "-schema-location"]
    assert len(locations) == 2  # noqa: PLR2004 (the Kubernetes kinds, the CRDs)
    for location in locations:
        assert "://" not in location
        assert location != "default"
        assert location.startswith(("/schemas/", "/chart/ci/crds/")), location
    assert "-strict" in args
    assert "-kubernetes-version" in args


def _run(*args: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(GENERATOR), *args],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
        check=False,
    )


CRD = {
    "apiVersion": "apiextensions.k8s.io/v1",
    "kind": "CustomResourceDefinition",
    "spec": {
        "group": "example.test",
        "names": {"kind": "Widget"},
        "versions": [
            {
                "name": "v1",
                "served": True,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "port": {"format": "int-or-string"},
                                    "labels": {"type": "object", "additionalProperties": True},
                                    "raw": {
                                        "type": "object",
                                        "properties": {"a": {"type": "string"}},
                                        "x-kubernetes-preserve-unknown-fields": True,
                                    },
                                },
                            }
                        },
                    }
                },
            },
            {"name": "v0", "served": False, "schema": {"openAPIV3Schema": {"type": "object"}}},
        ],
    },
}


def _crd_sandbox(tmp: Path) -> dict[str, str]:
    data = yaml.safe_dump(CRD).encode()
    sha = hashlib.sha256(data).hexdigest()
    (tmp / "cache").mkdir()
    (tmp / "cache" / sha).write_bytes(data)
    (tmp / "crds").mkdir()
    sources = tmp / "sources.tsv"
    sources.write_text(f"# comment\nexample\t1.0.0\thttps://x.test/1.0.0/w.yaml\t{sha}\tWidget\n")
    return {
        "CRD_SOURCES": str(sources),
        "CRD_DIR": str(tmp / "crds"),
        "CRD_CACHE": str(tmp / "cache"),
    }


def test_a_crd_becomes_a_strict_schema_per_served_version(tmp_path: Path) -> None:
    env = _crd_sandbox(tmp_path)
    assert _run("crds", "generate", env=env).returncode == 0
    files = sorted(p.relative_to(tmp_path / "crds") for p in (tmp_path / "crds").rglob("*.json"))
    assert files == [Path("example.test/widget_v1.json")]
    schema = json.loads((tmp_path / "crds" / files[0]).read_text())
    spec = schema["properties"]["spec"]
    assert schema["additionalProperties"] is False
    assert spec["additionalProperties"] is False
    assert spec["properties"]["port"] == {"oneOf": [{"type": "string"}, {"type": "integer"}]}
    assert spec["properties"]["labels"]["additionalProperties"] is True
    assert "additionalProperties" not in spec["properties"]["raw"]
    assert _run("crds", "check", env=env).returncode == 0


def test_check_fails_on_an_edited_or_extra_schema(tmp_path: Path) -> None:
    env = _crd_sandbox(tmp_path)
    assert _run("crds", "generate", env=env).returncode == 0
    path = tmp_path / "crds" / "example.test" / "widget_v1.json"
    path.write_text(path.read_text().replace('"additionalProperties": false', '"x": 1', 1))
    edited = _run("crds", "check", env=env)
    assert edited.returncode == 1
    assert "example.test/widget_v1.json" in edited.stderr
    assert _run("crds", "generate", env=env).returncode == 0
    (tmp_path / "crds" / "example.test" / "gadget_v1.json").write_text("{}\n")
    assert _run("crds", "check", env=env).returncode == 1


def test_a_cached_source_that_does_not_match_its_sha256_is_refused(tmp_path: Path) -> None:
    env = _crd_sandbox(tmp_path)
    cached = next((tmp_path / "cache").iterdir())
    cached.write_bytes(cached.read_bytes() + b"# changed\n")
    result = _run("crds", "generate", env=env)
    assert result.returncode == 1
    assert "checksum mismatch" in result.stderr


def test_a_listed_kind_missing_from_its_source_is_refused(tmp_path: Path) -> None:
    env = _crd_sandbox(tmp_path)
    sources = Path(env["CRD_SOURCES"])
    sources.write_text(sources.read_text().replace("\tWidget\n", "\tWidget,Gadget\n"))
    result = _run("crds", "generate", env=env)
    assert result.returncode == 1
    assert "no CRD for Gadget" in result.stderr


SPEC = {
    "definitions": {
        "io.k8s.api.apps.v1.Thing": {
            "type": "object",
            "required": ["spec"],
            "properties": {
                "spec": {"$ref": "#/definitions/io.k8s.api.apps.v1.ThingSpec"},
                "note": {"type": "string"},
            },
            "x-kubernetes-group-version-kind": [
                {"group": "apps", "version": "v1", "kind": "Thing"}
            ],
        },
        "io.k8s.api.apps.v1.ThingSpec": {
            "type": "object",
            "properties": {
                "port": {"$ref": "#/definitions/io.k8s.apimachinery.pkg.util.intstr.IntOrString"},
                "cpu": {"$ref": "#/definitions/io.k8s.apimachinery.pkg.api.resource.Quantity"},
                "self": {"$ref": "#/definitions/io.k8s.api.apps.v1.ThingSpec"},
            },
        },
        "io.k8s.apimachinery.pkg.util.intstr.IntOrString": {
            "type": "string",
            "format": "int-or-string",
        },
        "io.k8s.apimachinery.pkg.api.resource.Quantity": {"type": "string"},
        "io.k8s.api.core.v1.Note": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "x-kubernetes-group-version-kind": [{"group": "", "version": "v1", "kind": "Note"}],
        },
    }
}


def test_the_core_schemas_are_standalone_strict_and_named_like_kubeconforms_default(
    tmp_path: Path,
) -> None:
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC))
    result = _run("core", str(spec), str(tmp_path / "out"), env={})
    assert result.returncode == 0, result.stderr
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == [
        "note-v1.json",
        "thing-apps-v1.json",
    ]
    thing = json.loads((tmp_path / "out" / "thing-apps-v1.json").read_text())
    assert "$ref" not in json.dumps(thing)
    assert thing["additionalProperties"] is False
    assert thing["properties"]["note"]["type"] == ["string", "null"]
    spec_schema = thing["properties"]["spec"]
    assert spec_schema["type"] == "object"  # required: not nullable
    assert spec_schema["additionalProperties"] is False
    props = spec_schema["properties"]
    assert props["port"] == {"oneOf": [{"type": "string"}, {"type": "integer"}]}
    assert props["cpu"] == {"oneOf": [{"type": "string"}, {"type": "number"}]}
    assert props["self"] == {}  # a recursive definition is cut, not inlined forever


def _project(tmp: Path, env: dict[str, str]) -> Path:
    """A project with its own chart folder that holds the sources; the cache stays where it is."""
    project = tmp / "my project"
    crds = project / "helm" / "svc" / "ci" / "crds"
    crds.mkdir(parents=True)
    shutil.copy(env["CRD_SOURCES"], crds / "sources.tsv")
    return project


def test_the_sources_and_schemas_are_the_projects(tmp_path: Path) -> None:
    env = _crd_sandbox(tmp_path)
    project = _project(tmp_path, env)
    where = {"PROJECT_ROOT": str(project), "CHART": "helm/svc", "CRD_CACHE": env["CRD_CACHE"]}
    assert _run("crds", "generate", env=where).returncode == 0
    assert (project / "helm/svc/ci/crds/example.test/widget_v1.json").is_file()
    assert _run("crds", "check", env=where).returncode == 0
    missing = _run("crds", "check", env={**where, "CHART": "nope"})
    assert missing.returncode == 1
    assert "no sources file" in missing.stderr


def test_an_empty_sources_file_does_not_pass(tmp_path: Path) -> None:
    env = _crd_sandbox(tmp_path)
    Path(env["CRD_SOURCES"]).write_text("# nothing\n")
    result = _run("crds", "check", env=env)
    assert result.returncode == 1
    assert "no source in" in result.stderr


def test_a_project_root_that_is_no_folder_is_exit_2(tmp_path: Path) -> None:
    result = _run("crds", "check", env={"PROJECT_ROOT": str(tmp_path / "nope")})
    assert result.returncode == 2
    assert "PROJECT_ROOT is not a folder" in result.stderr


def _load(monkeypatch: pytest.MonkeyPatch, tmp: Path, rows: str) -> ModuleType:
    sources = tmp / "sources.tsv"
    sources.write_text(rows)
    monkeypatch.setenv("CRD_SOURCES", str(sources))
    monkeypatch.setenv("CRD_CACHE", str(tmp / "cache"))
    spec = importlib.util.spec_from_file_location(
        "kube_schemas", ROOT / "scripts/ci/kube_schemas.py"
    )
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["kube_schemas"] = module
    spec.loader.exec_module(module)
    return module


def _serve(
    monkeypatch: pytest.MonkeyPatch, module: ModuleType, files: dict[str, bytes]
) -> list[str]:
    seen: list[str] = []

    def urlopen(url: str, timeout: int) -> io.BytesIO:  # noqa: ARG001
        seen.append(url)
        return io.BytesIO(files[url])

    monkeypatch.setattr(module.urllib.request, "urlopen", urlopen)
    return seen


def test_only_the_missing_source_is_fetched_and_verified(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    a, b = b"crd a", b"crd b"
    sha_a, sha_b = hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()
    rows = (
        f"a\t1.0.0\thttps://github.com/o/a/releases/download/v1.0.0/a.yaml\t{sha_a}\tA\n"
        f"b\t1.0.0\thttps://github.com/o/b/releases/download/v1.0.0/b.yaml\t{sha_b}\tB\n"
    )
    module = _load(monkeypatch, tmp_path, rows)
    (tmp_path / "cache").mkdir()
    (tmp_path / "cache" / sha_a).write_bytes(a)  # the state of a cache that lost one file
    seen = _serve(
        monkeypatch, module, {"https://github.com/o/b/releases/download/v1.0.0/b.yaml": b}
    )
    assert module.fetch() == 0
    assert seen == ["https://github.com/o/b/releases/download/v1.0.0/b.yaml"]
    assert (tmp_path / "cache" / sha_b).read_bytes() == b
    assert module.fetch() == 0
    assert len(seen) == 1  # a complete cache fetches nothing


def test_a_fetched_source_that_does_not_match_its_pin_is_refused_and_not_cached(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    url = "https://github.com/o/a/releases/download/v1.0.0/a.yaml"
    module = _load(monkeypatch, tmp_path, f"a\t1.0.0\t{url}\t{'0' * 64}\tA\n")
    _serve(monkeypatch, module, {url: b"something else"})
    with pytest.raises(SystemExit):
        module.fetch()
    assert not (tmp_path / "cache" / ("0" * 64)).exists()


URL = "https://github.com/o/a/releases/download/v1.0.0/a.yaml"


class _Broken(io.BytesIO):
    def __init__(self, err: Exception | None = None) -> None:
        super().__init__()
        self.err = err or http.client.IncompleteRead(b"par", 10)

    def read(self, *_args: object) -> bytes:
        raise self.err


def _flaky(
    monkeypatch: pytest.MonkeyPatch, module: ModuleType, answers: list[object]
) -> tuple[list[int], list[float]]:
    """urlopen answers from the list (an exception is raised, the last one repeats); returns
    the call counter and the recorded sleeps. Nothing really sleeps."""
    calls: list[int] = []
    sleeps: list[float] = []

    def urlopen(url: str, timeout: int) -> io.BytesIO:  # noqa: ARG001
        calls.append(1)
        answer = answers[min(len(calls), len(answers)) - 1]
        if isinstance(answer, BaseException):
            raise answer
        assert isinstance(answer, io.BytesIO)
        return answer

    monkeypatch.setattr(module.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(time, "sleep", sleeps.append)
    return calls, sleeps


def _http(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(URL, code, "x", http.client.HTTPMessage(), None)


def _one(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, data: bytes) -> ModuleType:
    sha = hashlib.sha256(data).hexdigest()
    return _load(monkeypatch, tmp_path, f"a\t1.0.0\t{URL}\t{sha}\tA\n")


def test_a_refused_connection_is_tried_again_after_5_seconds(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data = b"crd a"
    module = _one(monkeypatch, tmp_path, data)
    refused = urllib.error.URLError(ConnectionRefusedError(111, "refused"))
    calls, sleeps = _flaky(monkeypatch, module, [refused, io.BytesIO(data)])
    assert module.fetch() == 0
    assert (len(calls), sleeps) == (2, [5])


def test_a_dropped_answer_and_a_cut_body_are_tried_again_with_the_waits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data = b"crd a"
    module = _one(monkeypatch, tmp_path, data)
    dropped = http.client.RemoteDisconnected("Remote end closed connection without response")
    calls, sleeps = _flaky(monkeypatch, module, [dropped, _Broken(), io.BytesIO(data)])
    assert module.fetch() == 0
    assert (len(calls), sleeps) == (3, [5, 20])


def test_five_failures_end_in_one_line_without_a_traceback_and_leave_no_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _one(monkeypatch, tmp_path, b"crd a")
    refused = urllib.error.URLError(ConnectionRefusedError(111, "refused"))
    calls, sleeps = _flaky(monkeypatch, module, [refused])
    with pytest.raises(SystemExit) as stop:
        module.fetch()
    assert stop.value.code == 1
    assert (len(calls), sleeps) == (5, [5, 20, 45, 60])
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1
    assert URL in err[0]
    assert "5 attempts" in err[0]
    assert "refused" in err[0]
    assert list((tmp_path / "cache").iterdir()) == []


def test_a_503_is_tried_again(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    data = b"crd a"
    module = _one(monkeypatch, tmp_path, data)
    calls, sleeps = _flaky(monkeypatch, module, [_http(503), io.BytesIO(data)])
    assert module.fetch() == 0
    assert (len(calls), sleeps) == (2, [5])


@pytest.mark.parametrize(
    "answer",
    [
        _http(429),
        TimeoutError("timed out"),
        http.client.BadStatusLine("junk"),
        _Broken(ssl.SSLError("bad record mac")),
    ],
    ids=["429", "timeout", "bad-status-line", "ssl-error-in-body"],
)
def test_other_network_failures_are_tried_again(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: object
) -> None:
    data = b"crd a"
    module = _one(monkeypatch, tmp_path, data)
    calls, sleeps = _flaky(monkeypatch, module, [answer, io.BytesIO(data)])
    assert module.fetch() == 0
    assert (len(calls), sleeps) == (2, [5])


def test_a_reason_with_line_breaks_stays_one_line(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _one(monkeypatch, tmp_path, b"crd a")
    _flaky(monkeypatch, module, [TimeoutError("a\nb")])
    with pytest.raises(SystemExit):
        module.fetch()
    assert len(capsys.readouterr().err.strip().splitlines()) == 1


def test_a_404_is_not_tried_again(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    module = _one(monkeypatch, tmp_path, b"crd a")
    calls, sleeps = _flaky(monkeypatch, module, [_http(404)])
    with pytest.raises(SystemExit):
        module.fetch()
    assert (len(calls), sleeps) == (1, [])


def test_a_wrong_checksum_is_not_tried_again(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _one(monkeypatch, tmp_path, b"crd a")
    calls, sleeps = _flaky(monkeypatch, module, [io.BytesIO(b"other")])
    with pytest.raises(SystemExit):
        module.fetch()
    assert (len(calls), sleeps) == (1, [])


def test_a_redirect_to_plain_http_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    class _Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/two":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"crd a")
            else:
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/two")
                self.end_headers()

        def log_message(self, *_args: object) -> None:
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _Redirect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        module = _one(monkeypatch, tmp_path, b"crd a")
        with pytest.raises(SystemExit) as stop:
            module.download("a", f"http://127.0.0.1:{server.server_port}/one")
    finally:
        server.shutdown()
        server.server_close()
    assert stop.value.code == 1
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1
    assert "non-https" in err[0]


@pytest.mark.parametrize(
    ("change", "said"),
    [
        (lambda row: row + row.replace("example", "other"), "listed more than once"),
        (lambda row: row.replace("https://", "http://"), "only https sources"),
        (lambda row: re.sub(r"\t[0-9a-f]{64}\t", "\tabc\t", row), "not a sha256"),
    ],
)
def test_each_crd_is_listed_once_by_https_and_sha256(
    tmp_path: Path, change: object, said: str
) -> None:
    env = _crd_sandbox(tmp_path)
    sources = Path(env["CRD_SOURCES"])
    row = sources.read_text().split("\n", 1)[1]
    sources.write_text(change(row))
    result = _run("crds", "check", env=env)
    assert result.returncode == 1
    assert said in result.stderr


def test_without_the_cache_the_check_fails_and_names_the_fetch(tmp_path: Path) -> None:
    env = _crd_sandbox(tmp_path)
    env["CRD_CACHE"] = str(tmp_path / "empty")
    result = _run("crds", "check", env=env)
    assert result.returncode == 1
    assert "run `kube_schemas.py crds fetch` first" in result.stderr


def test_the_kubeconform_script_fetches_nothing_itself() -> None:
    code = "\n".join(line for line in TEXT.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"\b(curl|wget)\b|crds fetch", code)
