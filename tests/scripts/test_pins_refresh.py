"""scripts/pins_refresh.py: the pin checks of a project (PROJECT_ROOT). No network."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.error
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PINS = ROOT / "tools" / "pins.tsv"
CONFIG = ROOT / "infra" / "security" / "config.yaml"
REQS = ROOT / "tools" / "requirements"
WRAPPER = ROOT / "scripts" / "pins-refresh.sh"
MISE_TOML = ROOT / "mise.toml"
MISE_LOCK = ROOT / "mise.lock"
SHA = re.compile(r"[0-9a-f]{64}")
FIELDS = 5
USAGE_EXIT = 2


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "pins_refresh", ROOT / "scripts" / "pins_refresh.py"
    )
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["pins_refresh"] = module
    spec.loader.exec_module(module)
    return module


pr = _load()
PRODUCTION_SOURCES = dict(pr.SOURCES)
VENDOR_CROSS_CHECK = pr.mise_vendor_problems

SAMPLE_SOURCES = {
    "helm4": ("sumfile", "{url}.sha256sum", "https://get.helm.sh/helm-v{ver}-{file}"),
    "kind": ("sumfile", "{url}.sha256sum", "https://github.com/kubernetes-sigs/kind/releases/download/v{ver}/{file}"),
    "kubectl": ("hashfile", "{url}.sha256", "https://dl.k8s.io/release/v{ver}/bin/linux/amd64/kubectl"),
    "yq": ("yq-columns", "{dir}/checksums", "https://github.com/mikefarah/yq/releases/download/v{ver}/{file}"),
    "squawk": ("gh-digest", "", "https://github.com/sbdchd/squawk/releases/download/v{ver}/{file}"),
    "gitleaks": ("sumfile", "{dir}/gitleaks_{ver}_checksums.txt", "https://github.com/gitleaks/gitleaks/releases/download/v{ver}/{file}"),
}  # fmt: skip


@pytest.fixture(autouse=True)
def _sample_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, source in SAMPLE_SOURCES.items():
        monkeypatch.setitem(pr.SOURCES, name, source)


@pytest.fixture(autouse=True)
def _no_mise_cross_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """The comparison with the vendors' files (network) has its own tests, below."""
    monkeypatch.setattr(pr, "mise_vendor_problems", lambda _config, _lock: [])


@pytest.fixture(autouse=True)
def _project(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Each test has an empty project of its own and no setting of the caller."""
    for name in (*pr.SETTINGS, "PROJECT_ROOT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(pr, "ROOT", tmp_path)


def _env(monkeypatch: pytest.MonkeyPatch, _tmp_path: Path, pins: Path) -> None:
    monkeypatch.setenv("PINS", str(pins))


def _lock_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, files: dict[str, str]) -> None:
    reqs = tmp_path / "reqs"
    reqs.mkdir(exist_ok=True)
    for name, text in files.items():
        (reqs / name).write_text(text)
    monkeypatch.setenv("REQS", str(reqs))
    monkeypatch.setattr(pr, "utcnow", lambda: NOW)


def rows() -> list[list[str]]:
    lines = [ln for ln in PINS.read_text().splitlines() if ln and not ln.startswith("#")]
    return [ln.split("\t") for ln in lines]


# --- structure of this repository's own pins ---


@pytest.mark.parametrize("row", rows(), ids=lambda r: f"{r[0]}-{r[2]}")
def test_row_shape(row: list[str]) -> None:
    assert len(row) == FIELDS
    name, version, _plat, url, sha = row
    if url.startswith("uv:"):
        assert sha == "-"
        return
    assert version in url, f"{name}: version {version} is not in its url"
    assert pr.url_problem(url) is None, f"{name}: {pr.url_problem(url)}"
    assert SHA.fullmatch(sha), f"{name}: sha256 is not 64 hex"


@pytest.mark.parametrize(
    "row", [r for r in rows() if r[3].startswith("uv:") and r[0] != "python"], ids=lambda r: r[0]
)
def test_uv_rows_have_a_lock_pinning_the_version(row: list[str]) -> None:
    name, version, _plat, url, _sha = row
    lock = REQS / f"{name}.txt"
    assert lock.is_file(), f"{name}: missing {lock}"
    ver, hashes = pr.parse_lock(lock.read_text(), url[len("uv:") :])
    assert ver == version
    assert hashes


def test_every_pin_of_this_repository_has_a_source_and_a_vendor_url() -> None:
    for row in rows():
        assert row[0] in PRODUCTION_SOURCES, row[0]
        address = PRODUCTION_SOURCES[row[0]][2]
        assert address == row[3] or pr.address_matches(address, row[3], row[1]), row[0]
    config = CONFIG.read_text()
    assert set(pr.parse_config_tools(config)) <= set(pr.CONFIG_SOURCES)
    assert set(pr.pip_tools(config)) == {"checkov", "guarddog"}
    assert pr.config_unread(config) == []
    for name, version in pr.pip_tools(config).items():
        assert pr.parse_lock((REQS / f"{name}.txt").read_text(), name)[0] == version


def test_the_real_locks_have_no_unread_line() -> None:
    for path in sorted(REQS.glob("*.txt")):
        assert pr.lock_syntax_problems(path.read_text()) == [], path.name


def test_the_real_lock_follows_the_real_config_from_the_implied_origins() -> None:
    assert pr.mise_problems(MISE_TOML.read_text(), MISE_LOCK.read_text()) == []
    github = {k for k in tomllib.loads(MISE_TOML.read_text())["tools"] if k.startswith("github:")}
    assert github <= set(pr.MISE_VENDOR_SUMS)


# --- mapping and parsing ---


def test_parse_sumfile_formats() -> None:
    h1, h2 = "a" * 64, "b" * 64
    text = f"{h1}  other.tar.gz\n{h2} *./_dist/tool-1.tgz\n"
    assert pr.sha_from_sumfile(text, "tool-1.tgz") == h2
    assert pr.sha_from_sumfile(text, "other.tar.gz") == h1
    with pytest.raises(pr.PinError):
        pr.sha_from_sumfile(text, "missing")


def test_yq_column_follows_the_published_order() -> None:
    order = "CRC32\nMD5\nSHA-256\nSHA-512\n"
    text = "yq_linux_amd64.tar.gz  c1  m5  " + "c" * 64 + "  s5\nyq_other  x  x  x  x\n"
    assert pr.sha_from_yq(text, order, "yq_linux_amd64.tar.gz") == "c" * 64


def _stub(monkeypatch: pytest.MonkeyPatch, files: dict[str, bytes]) -> list[str]:
    seen: list[str] = []

    def fake(url: str) -> bytes:
        seen.append(url)
        if url not in files:
            pr.fail(f"404 {url}")
        return files[url]

    monkeypatch.setattr(pr, "fetch", fake)
    return seen


def _pin(name: str, version: str, url: str, sha: str) -> object:
    return pr.Pin(name, version, "linux-amd64", url, sha)


@pytest.mark.parametrize(
    ("pin", "sums_url"),
    [
        (
            ("helm4", "4.3.2", "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz"),
            "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256sum",
        ),
        (
            (
                "kind",
                "0.33.0",
                "https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64",
            ),
            "https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64.sha256sum",
        ),
        (
            (
                "gitleaks",
                "8.1.0",
                "https://github.com/gitleaks/gitleaks/releases/download/v8.1.0/gitleaks_8.1.0_linux_x64.tar.gz",
            ),
            "https://github.com/gitleaks/gitleaks/releases/download/v8.1.0/gitleaks_8.1.0_checksums.txt",
        ),
    ],
)
def test_checksum_url_per_tool(
    monkeypatch: pytest.MonkeyPatch, pin: tuple[str, str, str], sums_url: str
) -> None:
    asset = pin[2].rsplit("/", 1)[1]
    seen = _stub(monkeypatch, {sums_url: f"{'d' * 64}  {asset}\n".encode()})
    assert pr.vendor_sha(_pin(*pin, "x")) == "d" * 64
    assert seen == [sums_url]


def test_kubectl_hash_only_file(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "https://dl.k8s.io/release/v1.0.0/bin/linux/amd64/kubectl"
    _stub(monkeypatch, {url + ".sha256": b"e" * 64})
    assert pr.vendor_sha(_pin("kubectl", "1.0.0", url, "x")) == "e" * 64


def test_github_release_digest_for_squawk(monkeypatch: pytest.MonkeyPatch) -> None:
    api = "https://api.github.com/repos/sbdchd/squawk/releases/tags/v2.0.0"
    body = (
        '{"assets": [{"name": "squawk-linux-x64", "digest": "sha256:' + "f" * 64 + '"}]}'
    ).encode()
    _stub(monkeypatch, {api: body})
    url = "https://github.com/sbdchd/squawk/releases/download/v2.0.0/squawk-linux-x64"
    assert pr.vendor_sha(_pin("squawk", "2.0.0", url, "x")) == "f" * 64


def test_a_data_file_at_a_tag_is_hashed_on_download(monkeypatch: pytest.MonkeyPatch) -> None:
    url = "https://raw.githubusercontent.com/kubernetes/kubernetes/v1.0.0/api/openapi-spec/swagger.json"
    _stub(monkeypatch, {url: b"archive"})
    row = _pin("k8s-openapi", "1.0.0", url, "x")
    assert pr.vendor_sha(row) == hashlib.sha256(b"archive").hexdigest()


def test_uv_row_checks_the_version_against_its_lock(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    lock = f"yamllint==1.0.0 \\\n    --hash=sha256:{'1' * 64} \\\n    --hash=sha256:{'2' * 64}\n"
    (tmp_path / "yamllint.txt").write_text(lock)
    monkeypatch.setenv("REQS", str(tmp_path))
    body = (
        '{"urls": [{"digests": {"sha256": "'
        + "1" * 64
        + '"}}, {"digests": {"sha256": "'
        + "2" * 64
        + '"}}]}'
    ).encode()
    _stub(monkeypatch, {"https://pypi.org/pypi/yamllint/1.0.0/json": body})
    pin = _pin("yamllint", "1.0.0", "uv:yamllint", "-")
    assert (
        pr.problem(pin) is None
    )  # the row only has to agree with its lock; PyPI is checked per lock
    assert "version" in (pr.problem(_pin("yamllint", "1.0.1", "uv:yamllint", "-")) or "")


def _scratch(tmp_path: Path, sha: str) -> Path:
    pins = tmp_path / "pins.tsv"
    url = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz"
    pins.write_text(f"# header\n\nhelm4\t4.3.2\tlinux-amd64\t{url}\t{sha}\n")
    return pins


def test_check_passes_names_the_drifting_pin_and_fails_on_fetch_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sums = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256sum"
    _stub(monkeypatch, {sums: f"{'a' * 64}  helm-v4.3.2-linux-amd64.tar.gz\n".encode()})
    _env(monkeypatch, tmp_path, _scratch(tmp_path, "a" * 64))
    assert pr.main(["--check"]) == 0
    _env(monkeypatch, tmp_path, _scratch(tmp_path, "b" * 64))
    assert pr.main(["--check"]) == 1
    assert "DRIFT helm4 4.3.2" in capsys.readouterr().out
    _stub(monkeypatch, {})
    assert pr.main(["--check"]) == 1
    assert "ERROR helm4" in capsys.readouterr().out


def test_update_writes_the_vendor_checksum_and_keeps_the_rest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sums = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256sum"
    _stub(monkeypatch, {sums: f"{'a' * 64}  helm-v4.3.2-linux-amd64.tar.gz\n".encode()})
    pins = _scratch(tmp_path, "b" * 64)
    _env(monkeypatch, tmp_path, pins)
    assert pr.main([]) == 0
    text = pins.read_text()
    assert text.startswith("# header\n\nhelm4\t4.3.2\tlinux-amd64\t")
    assert text.endswith(f"\t{'a' * 64}\n")
    assert pr.main(["--check"]) == 0


def test_check_with_a_base_only_looks_at_changed_rows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pins = _scratch(tmp_path, "b" * 64)
    _env(monkeypatch, tmp_path, pins)
    old = pins.read_text()

    def fake_show(_base: str, rel: str) -> str:
        if rel in pr.WATCHED:
            return (pr.ROOT / rel).read_text() if (pr.ROOT / rel).is_file() else ""
        return old if rel.endswith("pins.tsv") else ""

    monkeypatch.setattr(pr, "git_show", fake_show)
    seen = _stub(monkeypatch, {})
    assert pr.main(["--check", "--base", "origin-sha"]) == 0  # unchanged: nothing is fetched
    assert seen == []
    old = old.replace("4.3.2", "4.3.1")  # the base had another version: the row changed
    assert pr.main(["--check", "--base", "origin-sha"]) == 1
    assert seen


NOW = datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
OLD = "2026-01-01T00:00:00.000000Z"
YOUNG = "2026-11-20T00:00:00.000000Z"


def _pypi(files: list[tuple[str, str]]) -> bytes:
    urls = [{"digests": {"sha256": h}, "upload_time_iso_8601": t} for h, t in files]
    return json.dumps({"urls": urls}).encode()


def _lock(name: str, version: str, hashes: list[str]) -> str:
    return f"{name}=={version} \\\n" + " \\\n".join(f"    --hash=sha256:{h}" for h in hashes) + "\n"


@pytest.mark.parametrize(
    ("name", "url"),
    [
        ("kind", "https://github.com/evil/kind/releases/download/v0.33.0/kind-linux-amd64"),
        ("helm4", "https://evil.example/helm-v4.3.2-linux-amd64.tar.gz"),
        ("squawk", "https://github.com/evil/squawk/releases/download/v2.0.0/squawk-linux-x64"),
        ("k8s-openapi", "https://github.com/evil/kubernetes/v1.0.0/swagger.json"),
        ("yamllint", "uv:yamllint-lookalike"),
    ],
)
def test_a_look_alike_vendor_is_refused_before_any_fetch(
    monkeypatch: pytest.MonkeyPatch, name: str, url: str
) -> None:
    seen = _stub(monkeypatch, {})
    with pytest.raises(pr.PinError, match="not the vendor.s address"):
        pr.problem(_pin(name, "1", url, "a" * 64))
    assert seen == []


def test_a_look_alike_row_fails_the_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pins = tmp_path / "pins.tsv"
    url = "https://github.com/evil/kind/releases/download/v0.33.0/kind-linux-amd64"
    pins.write_text(f"kind\t0.33.0\tlinux-amd64\t{url}\t{'a' * 64}\n")
    _env(monkeypatch, tmp_path, pins)
    seen = _stub(monkeypatch, {})
    assert pr.main(["--check"]) == 1
    assert "ERROR kind" in capsys.readouterr().out
    assert seen == []


def test_negative_vendor_files(monkeypatch: pytest.MonkeyPatch) -> None:
    kubectl = "https://dl.k8s.io/release/v1.0.0/bin/linux/amd64/kubectl"
    _stub(monkeypatch, {kubectl + ".sha256": b"not-hex"})
    with pytest.raises(pr.PinError, match="sha256"):
        pr.vendor_sha(_pin("kubectl", "1.0.0", kubectl, "x"))
    api = "https://api.github.com/repos/sbdchd/squawk/releases/tags/v2.0.0"
    url = "https://github.com/sbdchd/squawk/releases/download/v2.0.0/squawk-linux-x64"
    for body in (
        b'{"assets": []}',
        b'{"assets": [{"name": "squawk-linux-x64", "digest": null}]}',
        b'{"assets": [{"name": "squawk-linux-x64", "digest": "sha1:abc"}]}',
    ):
        _stub(monkeypatch, {api: body})
        with pytest.raises(pr.PinError, match="digest"):
            pr.vendor_sha(_pin("squawk", "2.0.0", url, "x"))
    yq = "https://github.com/mikefarah/yq/releases/download/v4.0.0/yq_linux_amd64.tar.gz"
    base = "https://github.com/mikefarah/yq/releases/download/v4.0.0"
    _stub(
        monkeypatch,
        {
            f"{base}/checksums": b"yq_linux_amd64.tar.gz a b",
            f"{base}/checksums_hashes_order": b"MD5\nSHA-1\n",
        },
    )
    with pytest.raises(pr.PinError, match="SHA-256"):
        pr.vendor_sha(_pin("yq", "4.0.0", yq, "x"))


def _cfg_base(tool: str, version: str) -> str:
    repo = pr.CONFIG_SOURCES[tool][0]
    return f"https://github.com/{repo}/releases/download/{version}"


def test_config_sha256_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    base = _cfg_base("syft", "v1.0.0")
    listing = f"{'a' * 64}  syft_1.0.0_linux_amd64.tar.gz\n".encode()
    _stub(monkeypatch, {f"{base}/syft_1.0.0_checksums.txt": listing})
    assert pr.config_problem("syft", "v1.0.0") is None
    _stub(monkeypatch, {f"{base}/syft_1.0.0_checksums.txt": f"{'a' * 64}  other.tar.gz\n".encode()})
    with pytest.raises(pr.PinError, match="not listed"):
        pr.config_problem("syft", "v1.0.0")


def test_config_md5_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    base = _cfg_base("sbom-utility", "v0.1.0")
    md5 = f"{base}/sbom-utility-v0.1.0-linux-amd64.tar.gz.md5"
    _stub(monkeypatch, {md5: b"d" * 32 + b"\n"})
    assert pr.config_problem("sbom-utility", "v0.1.0") is None
    _stub(monkeypatch, {md5: b"nope"})
    assert pr.config_problem("sbom-utility", "v0.1.0")


def test_run_tool_reports_ok_drift_and_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = _cfg_base("sbom-utility", "v0.1.0")
    md5 = f"{base}/sbom-utility-v0.1.0-linux-amd64.tar.gz.md5"
    _stub(monkeypatch, {md5: b"d" * 32})
    assert pr.run_tool("sbom-utility", "v0.1.0") is False
    assert "ok sbom-utility v0.1.0 (config.yaml)" in capsys.readouterr().out
    _stub(monkeypatch, {md5: b"nope"})
    assert pr.run_tool("sbom-utility", "v0.1.0") is True
    assert "DRIFT sbom-utility" in capsys.readouterr().out
    _stub(monkeypatch, {})
    assert pr.run_tool("sbom-utility", "v0.1.0") is True
    assert "ERROR sbom-utility" in capsys.readouterr().out


def test_a_config_tool_with_no_vendor_checksum_fails_the_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("tools:\n  syft: v1.0.0\n")
    (tmp_path / "pins.tsv").write_text("# none\n")
    _env(monkeypatch, tmp_path, tmp_path / "pins.tsv")
    monkeypatch.setenv("SECURITY_CONFIG", str(config))
    _stub(monkeypatch, {})
    assert pr.main(["--check"]) == 1
    assert "ERROR syft" in capsys.readouterr().out


def test_every_lock_entry_is_checked_against_pypi_hashes_and_age(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    lock = _lock("yamllint", "1.0.0", ["1" * 64]) + _lock("colorama", "0.4.6", ["2" * 64, "3" * 64])
    _lock_dir(monkeypatch, tmp_path, {"yamllint.txt": lock})
    pypi = "https://pypi.org/pypi/{}/{}/json"
    _stub(
        monkeypatch,
        {
            pypi.format("yamllint", "1.0.0"): _pypi([("1" * 64, OLD)]),
            pypi.format("colorama", "0.4.6"): _pypi(
                [("2" * 64, OLD), ("3" * 64, OLD), ("4" * 64, OLD)]
            ),
        },
    )
    assert pr.lock_problems(tmp_path / "reqs" / "yamllint.txt") == []
    _stub(
        monkeypatch,
        {
            pypi.format("yamllint", "1.0.0"): _pypi([("9" * 64, OLD)]),
            pypi.format("colorama", "0.4.6"): _pypi([("2" * 64, OLD), ("3" * 64, OLD)]),
        },
    )
    assert any(
        "yamllint" in p and "hash" in p
        for p in pr.lock_problems(tmp_path / "reqs" / "yamllint.txt")
    )


def test_a_transitive_package_younger_than_seven_days_is_named(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    lock = _lock("yamllint", "1.0.0", ["1" * 64]) + _lock("pyyaml", "6.0.4", ["2" * 64])
    _lock_dir(monkeypatch, tmp_path, {"yamllint.txt": lock})
    _stub(
        monkeypatch,
        {
            "https://pypi.org/pypi/yamllint/1.0.0/json": _pypi([("1" * 64, OLD)]),
            "https://pypi.org/pypi/pyyaml/6.0.4/json": _pypi([("2" * 64, YOUNG)]),
        },
    )
    problems = pr.lock_problems(tmp_path / "reqs" / "yamllint.txt")
    assert len(problems) == 1
    assert "pyyaml 6.0.4" in problems[0]
    assert "7 days" in problems[0]


def test_the_check_runs_the_lock_check_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "pins.tsv").write_text("# none\n")
    _env(monkeypatch, tmp_path, tmp_path / "pins.tsv")
    _lock_dir(monkeypatch, tmp_path, {"pyyaml.txt": _lock("pyyaml", "6.0.3", ["2" * 64])})
    _stub(monkeypatch, {"https://pypi.org/pypi/pyyaml/6.0.3/json": _pypi([("2" * 64, OLD)])})
    assert pr.main(["--check"]) == 0
    assert "ok lock pyyaml" in capsys.readouterr().out
    _stub(monkeypatch, {})
    assert pr.main(["--check"]) == 1
    assert "ERROR lock pyyaml" in capsys.readouterr().out


def test_the_regeneration_command_is_the_documented_one_with_a_cutoff() -> None:
    documented = (
        "uv pip compile --no-config --generate-hashes --no-header --python-version 3.13"
        " --python-platform x86_64-unknown-linux-gnu"
    )
    cmd = pr.compile_command(Path("lock.txt"), Path("c.txt"), NOW)
    assert cmd[0] == pr.UV
    assert " ".join(["uv", *(c for c in cmd[1:] if c != "--quiet")]).startswith(documented)
    assert cmd[cmd.index("--exclude-newer") + 1] == "2026-11-14T12:00:00Z"
    assert cmd[cmd.index("-c") + 1] == "c.txt"
    assert cmd[cmd.index("-o") + 1] == "lock.txt"  # relative to the lock's directory
    assert "--upgrade" not in cmd
    assert "--no-annotate" not in cmd


def test_regeneration_constrains_pyyaml_and_writes_only_where_told(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _lock_dir(monkeypatch, tmp_path, {"pyyaml.txt": _lock("pyyaml", "6.0.3", ["2" * 64])})
    calls: list[tuple[list[str], str, str]] = []

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        constraint = Path(cmd[cmd.index("-c") + 1]).read_text()
        calls.append((cmd, str(kw["input"]), constraint))
        (Path(str(kw["cwd"])) / cmd[cmd.index("-o") + 1]).write_text("yamllint==1.2.3\n")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(pr.subprocess, "run", fake_run)
    pr.regenerate_lock(pr.Pin("yamllint", "1.2.3", "any", "uv:yamllint", "-"))
    (cmd, stdin, constraint) = calls[0]
    assert stdin == "yamllint==1.2.3\n"
    assert constraint.strip() == "pyyaml==6.0.3"
    assert cmd[cmd.index("-o") + 1] == "yamllint.txt"


def _base_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, old: dict[str, str]) -> None:
    pins = _scratch(tmp_path, "b" * 64)
    _env(monkeypatch, tmp_path, pins)
    monkeypatch.setattr(pr, "utcnow", lambda: NOW)
    old = {**old, "tools/pins.tsv": pins.read_text()}

    def fake_show(_base: str, rel: str) -> str:
        if rel in pr.WATCHED:
            return (pr.ROOT / rel).read_text() if (pr.ROOT / rel).is_file() else ""
        if rel.endswith("pins.tsv"):
            return old["tools/pins.tsv"]
        return old.get("lock", "") if rel.endswith(".txt") else ""

    monkeypatch.setattr(pr, "git_show", fake_show)


def test_base_selects_a_changed_config_tool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("tools:\n  syft: v1.0.0\n")
    _base_env(monkeypatch, tmp_path, {})
    monkeypatch.setenv("SECURITY_CONFIG", str(config))
    _stub(monkeypatch, {})
    assert (
        pr.main(["--check", "--base", "x"]) == 1
    )  # syft is new against the base: checked, and unreachable
    assert "ERROR syft" in capsys.readouterr().out


def test_base_selects_a_lock_only_change(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _base_env(
        monkeypatch,
        tmp_path,
        {"lock": "old\n"},
    )
    _lock_dir(monkeypatch, tmp_path, {"yamllint.txt": _lock("yamllint", "1.0.0", ["1" * 64])})
    _stub(monkeypatch, {"https://pypi.org/pypi/yamllint/1.0.0/json": _pypi([("1" * 64, OLD)])})
    assert pr.main(["--check", "--base", "x"]) == 0
    assert "ok lock yamllint" in capsys.readouterr().out


@pytest.mark.parametrize("watched", ["scripts/pins_refresh.py", ".github/workflows/pins.yml"])
def test_a_change_to_the_checker_checks_every_row(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, watched: str
) -> None:
    pins = _scratch(tmp_path, "b" * 64)
    _env(monkeypatch, tmp_path, pins)
    same = pins.read_text()

    def fake_show(_base: str, rel: str) -> str:
        if rel == watched:
            return "an older version\n"
        return (
            same
            if rel.endswith("pins.tsv")
            else (pr.ROOT / rel).read_text()
            if (pr.ROOT / rel).is_file()
            else ""
        )

    monkeypatch.setattr(pr, "git_show", fake_show)
    seen = _stub(monkeypatch, {})
    assert pr.main(["--check", "--base", "x"]) == 1
    assert seen, "the unchanged row was not checked although the checker changed"


def test_authorization_is_not_copied_to_redirects_and_http_redirects_are_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    request = pr.build_request("https://api.github.com/x")
    assert not request.headers.get("Authorization")
    assert request.unredirected_hdrs.get("Authorization") == "Bearer t"
    assert "Authorization" not in pr.build_request("https://example.org/x").unredirected_hdrs
    handler = pr.HttpsOnlyRedirect()
    with pytest.raises(pr.PinError, match="non-https redirect"):
        handler.redirect_request(request, None, 302, "Found", {}, "http://example.org/x")


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://x", code, "err", None, None)  # type: ignore[arg-type]


@pytest.mark.parametrize("transient", [429, 500, 503])
def test_transient_failures_are_retried_with_backoff(
    monkeypatch: pytest.MonkeyPatch, transient: int
) -> None:
    outcomes: list[object] = [_http_error(transient), TimeoutError("slow"), b"data"]
    outcomes_made = outcomes[:-1]
    slept: list[float] = []

    def fake_open(_request: object) -> bytes:
        item = outcomes.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item  # type: ignore[return-value]

    monkeypatch.setattr(pr, "open_url", fake_open)
    monkeypatch.setattr(pr.time, "sleep", slept.append)
    assert pr.fetch("https://x/y") == b"data"
    assert len(slept) == len(outcomes_made)
    assert slept[1] > slept[0]


def test_a_404_is_never_retried_and_retries_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts: list[int] = []

    def always(code: int) -> object:
        def fake_open(_request: object) -> bytes:
            attempts.append(code)
            raise _http_error(code)

        return fake_open

    monkeypatch.setattr(pr.time, "sleep", lambda _s: None)
    monkeypatch.setattr(pr, "open_url", always(404))
    with pytest.raises(pr.PinError):
        pr.fetch("https://x/y")
    assert attempts == [404]
    attempts.clear()
    slept: list[float] = []
    monkeypatch.setattr(pr.time, "sleep", slept.append)
    monkeypatch.setattr(pr, "open_url", always(503))
    with pytest.raises(pr.PinError):
        pr.fetch("https://x/y")
    assert len(attempts) == pr.ATTEMPTS == len(slept) + 1
    # A busy file server needs about two minutes, and the job has 15.
    assert 120 <= sum(slept) <= 180


def test_the_constraint_source_is_removed_from_the_via_lines() -> None:
    raw = (
        "pyyaml==6.0.3 \\\n    --hash=sha256:aa\n"
        "    # via\n    #   -c /tmp/x/constraints.txt\n    #   yamale\n"
        "six==1 \\\n    --hash=sha256:bb\n"
        "    # via\n    #   -c /tmp/x/constraints.txt\n    #   a\n    #   b\n"
    )
    tidy = pr.tidy_annotations(raw)
    assert "constraints.txt" not in tidy
    assert "    # via yamale\n" in tidy
    assert "    # via\n    #   a\n    #   b\n" in tidy


def test_only_the_files_a_lock_records_are_age_checked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _lock_dir(monkeypatch, tmp_path, {"yamllint.txt": _lock("pyyaml", "6.0.4", ["2" * 64])})
    path = tmp_path / "reqs" / "yamllint.txt"
    url = "https://pypi.org/pypi/pyyaml/6.0.4/json"
    _stub(monkeypatch, {url: _pypi([("2" * 64, OLD), ("5" * 64, YOUNG)])})
    assert pr.lock_problems(path) == []  # the recent file is not one the lock installs
    _stub(monkeypatch, {url: _pypi([("2" * 64, YOUNG), ("5" * 64, OLD)])})
    problems = pr.lock_problems(path)
    assert len(problems) == 1
    assert "7 days" in problems[0]


GOOD_LOCK = _lock("yamllint", "1.0.0", ["1" * 64, "2" * 64])


@pytest.mark.parametrize(
    "extra",
    [
        "--extra-index-url https://evil.example/simple\n",
        "--index-url https://evil.example/simple\n",
        "-f https://evil.example/wheels\n",
        "-r other.txt\n",
        "-c constraints.txt\n",
        "--trusted-host evil.example\n",
        f"foo==1 --hash=sha256:{'3' * 64}\n",
        "foo>=1\n",
        "git+https://evil.example/foo.git\n",
    ],
)
def test_any_unparsed_or_option_line_in_a_lock_is_drift(extra: str) -> None:
    for text in (GOOD_LOCK + extra, extra + GOOD_LOCK):
        problems = pr.lock_syntax_problems(text)
        assert problems, extra
        assert "line" in problems[0] or "no " in problems[0]


def test_an_empty_lock_or_an_entry_without_hashes_is_drift() -> None:
    assert pr.lock_syntax_problems("")
    assert pr.lock_syntax_problems("# only a comment\n")
    assert pr.lock_syntax_problems("foo==1 \\\n")


def test_the_check_fails_a_lock_with_an_index_option(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "pins.tsv").write_text("# none\n")
    _env(monkeypatch, tmp_path, tmp_path / "pins.tsv")
    lock = "--extra-index-url https://evil.example/simple\n" + GOOD_LOCK
    _lock_dir(monkeypatch, tmp_path, {"yamllint.txt": lock})
    _stub(
        monkeypatch,
        {"https://pypi.org/pypi/yamllint/1.0.0/json": _pypi([("1" * 64, OLD), ("2" * 64, OLD)])},
    )
    assert pr.main(["--check"]) == 1
    assert "DRIFT lock yamllint" in capsys.readouterr().out


GOOD = "https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64"


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/kubernetes-sigs/kind/releases/download/../../../../evil/kind/releases/download/v0.33.0/kind-linux-amd64",
        "https://github.com/kubernetes-sigs/kind/releases/download/%2e%2e/%2e%2e/evil/x",
        "https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64?x=1",
        "https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64#frag",
        "https://user@github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64",
        "https://github.com:443/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64",
        "https://github.com/kubernetes-sigs/kind/releases/download//v0.33.0/kind-linux-amd64",
        "http://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64",
    ],
)
def test_a_url_that_escapes_the_vendor_prefix_is_refused(url: str) -> None:
    assert pr.url_problem(url)
    with pytest.raises(pr.PinError, match=r"not the vendor.s address|plain https"):
        pr.check_prefix(_pin("kind", "0.33.0", url, "a" * 64))


def test_a_plain_vendor_url_is_accepted() -> None:
    assert pr.url_problem(GOOD) is None
    pr.check_prefix(_pin("kind", "0.33.0", GOOD, "a" * 64))


def test_no_absolute_path_is_ever_written_into_a_lock() -> None:
    raw = (
        "yamale==6.1.0 \\\n    --hash=sha256:aa\n"
        "pyyaml==6.0.3 \\\n    --hash=sha256:bb\n    # via\n    #   -c /tmp/x/constraints.txt\n"
        "    #   -r /work/in.txt\n    #   yamale\n"
        "six==1 \\\n    --hash=sha256:cc\n    # via -r /work/in.txt\n"
        "idna==3 \\\n    --hash=sha256:dd\n"
        "    # via\n    #   -r /scratch/in.txt\n    #   a\n    #   b\n"
    )
    tidy = pr.tidy_annotations(raw)
    assert not re.search(r"-[rc] /", tidy)
    assert "    # via yamale\n" in tidy
    assert "    # via a\n" not in tidy
    assert "    # via\n    #   a\n    #   b\n" in tidy
    assert "six==1" in tidy
    assert "# via -r" not in tidy


def test_the_command_uses_repo_relative_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _lock_dir(monkeypatch, tmp_path, {"pyyaml.txt": _lock("pyyaml", "6.0.3", ["2" * 64])})
    seen: dict[str, object] = {}

    def fake_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        seen["cmd"], seen["cwd"] = cmd, kw.get("cwd")
        (Path(str(kw["cwd"])) / cmd[cmd.index("-o") + 1]).write_text("yamllint==1.2.3\n")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(pr.subprocess, "run", fake_run)
    pr.regenerate_lock(pr.Pin("yamllint", "1.2.3", "any", "uv:yamllint", "-"))
    cmd = seen["cmd"]
    assert isinstance(cmd, list)
    assert cmd[cmd.index("-o") + 1] == "yamllint.txt"
    assert seen["cwd"] == tmp_path / "reqs"


CRD_URL = (
    "https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml"
)


def _crd_sources(tmp_path: Path, sha: str, url: str = CRD_URL) -> Path:
    path = tmp_path / "sources.tsv"
    path.write_text(f"# header\ngateway-api\t1.7.0\t{url}\t{sha}\tHTTPRoute\n")
    return path


def test_a_crd_source_is_checked_against_the_file_at_its_version(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _env(monkeypatch, tmp_path, _scratch(tmp_path, "a" * 64))
    sums = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256sum"
    body = b"crds"
    _stub(
        monkeypatch, {sums: f"{'a' * 64}  helm-v4.3.2-linux-amd64.tar.gz\n".encode(), CRD_URL: body}
    )
    sources = _crd_sources(tmp_path, hashlib.sha256(body).hexdigest())
    monkeypatch.setenv("CRD_SOURCES", str(sources))
    assert pr.main(["--check"]) == 0
    assert "ok crd gateway-api 1.7.0" in capsys.readouterr().out
    sources = _crd_sources(tmp_path, "b" * 64)
    assert pr.main(["--check"]) == 1
    assert "DRIFT crd gateway-api 1.7.0" in capsys.readouterr().out
    assert sources.read_text().count("b" * 64) == 1  # --check writes nothing


def test_an_update_writes_the_crd_sources_sha256(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _env(monkeypatch, tmp_path, tmp_path / "pins.tsv")
    (tmp_path / "pins.tsv").write_text("# none\n")
    _stub(monkeypatch, {CRD_URL: b"crds"})
    sources = _crd_sources(tmp_path, "b" * 64)
    monkeypatch.setenv("CRD_SOURCES", str(sources))
    assert pr.main([]) == 0
    sha = hashlib.sha256(b"crds").hexdigest()
    assert sources.read_text() == f"# header\ngateway-api\t1.7.0\t{CRD_URL}\t{sha}\tHTTPRoute\n"


def test_a_crd_source_outside_the_known_vendors_is_refused_before_any_fetch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _env(monkeypatch, tmp_path, tmp_path / "pins.tsv")
    (tmp_path / "pins.tsv").write_text("# none\n")
    seen = _stub(monkeypatch, {})
    monkeypatch.setenv(
        "CRD_SOURCES", str(_crd_sources(tmp_path, "a" * 64, "https://evil.test/v1.7.0/x.yaml"))
    )
    assert pr.main(["--check"]) == 1
    assert "ERROR crd gateway-api" in capsys.readouterr().out
    assert seen == []


def test_with_a_base_only_changed_crd_rows_are_checked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _env(monkeypatch, tmp_path, tmp_path / "pins.tsv")
    (tmp_path / "pins.tsv").write_text("# none\n")
    sources = _crd_sources(tmp_path, "b" * 64)
    monkeypatch.setenv("CRD_SOURCES", str(sources))
    old = sources.read_text()

    def fake_show(_base: str, rel: str) -> str:
        if rel in pr.WATCHED:
            return (pr.ROOT / rel).read_text() if (pr.ROOT / rel).is_file() else ""
        return old if rel.endswith("sources.tsv") else "# none\n"

    monkeypatch.setattr(pr, "git_show", fake_show)
    seen = _stub(monkeypatch, {})
    assert pr.main(["--check", "--base", "origin-sha"]) == 0
    assert seen == []
    old = old.replace("1.7.0", "1.6.3")
    assert pr.main(["--check", "--base", "origin-sha"]) == 1
    assert seen


def _stopped_replace(*_args: object, **_kw: object) -> None:
    msg = "stopped here"
    raise OSError(msg)


def _names(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir())


def test_a_write_stopped_at_the_rename_leaves_the_old_pins_file_and_no_temp_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sums = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256sum"
    _stub(monkeypatch, {sums: f"{'a' * 64}  helm-v4.3.2-linux-amd64.tar.gz\n".encode()})
    pins = _scratch(tmp_path, "b" * 64)
    _env(monkeypatch, tmp_path, pins)
    old, before = pins.read_text(), _names(tmp_path)
    monkeypatch.setattr(pr.os, "replace", _stopped_replace)
    with pytest.raises(OSError, match="stopped here"):
        pr.main([])
    assert pins.read_text() == old
    assert _names(tmp_path) == before


def test_a_write_stopped_at_the_rename_leaves_the_old_crd_sources(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _env(monkeypatch, tmp_path, tmp_path / "pins.tsv")
    (tmp_path / "pins.tsv").write_text("# none\n")
    _stub(monkeypatch, {CRD_URL: b"crds"})
    sources = _crd_sources(tmp_path, "b" * 64)
    monkeypatch.setenv("CRD_SOURCES", str(sources))
    old, before = sources.read_text(), _names(tmp_path)
    monkeypatch.setattr(pr.os, "replace", _stopped_replace)
    with pytest.raises(OSError, match="stopped here"):
        pr.main([])
    assert sources.read_text() == old
    assert _names(tmp_path) == before


def test_a_write_keeps_the_file_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sums = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256sum"
    _stub(monkeypatch, {sums: f"{'a' * 64}  helm-v4.3.2-linux-amd64.tar.gz\n".encode()})
    pins = _scratch(tmp_path, "b" * 64)
    pins.chmod(0o640)
    _env(monkeypatch, tmp_path, pins)
    assert pr.main([]) == 0
    assert pins.read_text().endswith(f"\t{'a' * 64}\n")
    assert oct(pins.stat().st_mode & 0o777) == oct(0o640)


def test_a_malformed_pins_row_is_one_line_with_file_row_and_reason(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pins = tmp_path / "pins.tsv"
    pins.write_text("# header\nhelm4\t4.3.2\tlinux-amd64\n")
    _env(monkeypatch, tmp_path, pins)
    assert pr.main(["--check"]) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert "pins.tsv:2" in err
    assert "5 tab-separated fields" in err
    assert "helm4" not in err


def test_a_malformed_crd_sources_row_is_one_line_with_file_row_and_reason(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _env(monkeypatch, tmp_path, tmp_path / "pins.tsv")
    (tmp_path / "pins.tsv").write_text("# none\n")
    sources = tmp_path / "sources.tsv"
    sources.write_text("# header\n# more\ngateway-api\t1.7.0\n")
    monkeypatch.setenv("CRD_SOURCES", str(sources))
    assert pr.main(["--check"]) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert "sources.tsv:3" in err
    assert "5 tab-separated fields" in err


def test_a_base_that_git_does_not_know_says_so_and_checks_every_row(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sums = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256sum"
    seen = _stub(monkeypatch, {sums: f"{'a' * 64}  helm-v4.3.2-linux-amd64.tar.gz\n".encode()})
    _env(monkeypatch, tmp_path, _scratch(tmp_path, "a" * 64))
    assert pr.main(["--check", "--base", "no-such-ref-for-the-test"]) == 0
    out = capsys.readouterr().out
    assert out.count("no-such-ref-for-the-test") == 1
    assert "not known to git" in out
    assert "every row" in out
    assert seen == [sums]


def test_uv_missing_is_a_missing_tool_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(pr, "UV_COMPILE", [str(tmp_path / "no-such-uv"), "pip", "compile"])
    pins = tmp_path / "pins.tsv"
    pins.write_text("yamllint\t1.0.1\tany\tuv:yamllint\t-\n")
    _env(monkeypatch, tmp_path, pins)
    _lock_dir(monkeypatch, tmp_path, {"yamllint.txt": _lock("yamllint", "1.0.0", ["1" * 64])})
    assert pr.main([]) == 127  # noqa: PLR2004
    err = capsys.readouterr().err
    assert "missing tool: uv; run make tools" in err


# --- what a project may lack, and what it may not ---

SUMS = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz.sha256sum"
GOOD_SUMS = {SUMS: f"{'a' * 64}  helm-v4.3.2-linux-amd64.tar.gz\n".encode()}


def _tools_pins(tmp_path: Path, sha: str = "a" * 64) -> Path:
    (tmp_path / "tools").mkdir(exist_ok=True)
    pins = tmp_path / "tools" / "pins.tsv"
    pins.write_text(_scratch(tmp_path, sha).read_text())
    return pins


def test_a_default_that_is_not_there_is_named_as_not_checked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, GOOD_SUMS)
    _tools_pins(tmp_path)
    assert pr.main(["--check"]) == 0
    out = capsys.readouterr().out
    assert "ok helm4" in out
    for setting, default in pr.SETTINGS.items():
        assert (f"not checked: {default} is not there ({setting})" in out) == (setting != "PINS")


@pytest.mark.parametrize("setting", ["PINS", "SECURITY_CONFIG", "REQS", "CRD_SOURCES", "MISE_TOML"])
def test_a_setting_that_names_nothing_is_an_error_before_any_fetch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    setting: str,
) -> None:
    seen = _stub(monkeypatch, GOOD_SUMS)
    _tools_pins(tmp_path)
    monkeypatch.setenv(setting, "gone")
    assert pr.main(["--check"]) == 1
    assert f"{setting} names a missing file: gone" in capsys.readouterr().err
    assert seen == []


@pytest.mark.parametrize("content", [None, "# nothing\n"])
def test_a_run_that_finds_no_pin_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str | None
) -> None:
    if content:
        (tmp_path / "tools").mkdir()
        (tmp_path / "tools" / "pins.tsv").write_text(content)
    assert pr.main(["--check"]) == 1
    assert "no pin found" in capsys.readouterr().out


def test_a_name_that_matches_no_pin_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _tools_pins(tmp_path)
    assert pr.main(["--check", "nothing"]) == 1
    assert "no pin named nothing" in capsys.readouterr().out


@pytest.mark.parametrize("default", ["tools/pins.tsv", "tools"])
def test_a_default_behind_a_link_is_refused_and_its_text_is_not_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], default: str
) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / "pins.tsv").write_text("SECRET-LINE\n")
    if default == "tools":
        (tmp_path / "tools").symlink_to(outside)
    else:
        (tmp_path / "tools").mkdir()
        (tmp_path / default).symlink_to(outside / "pins.tsv")
    assert pr.main(["--check"]) == 1
    printed = capsys.readouterr()
    assert "is a link" in printed.err
    assert "SECRET-LINE" not in printed.out + printed.err


def test_one_bad_url_stops_every_request(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seen = _stub(monkeypatch, GOOD_SUMS)
    pins = _tools_pins(tmp_path)
    evil = "https://evil.example/v0.33.0/kind-linux-amd64"
    pins.write_text(pins.read_text() + f"kind\t0.33.0\tlinux-amd64\t{evil}\t{'a' * 64}\n")
    _crd_sources(tmp_path, "a" * 64)
    monkeypatch.setenv("CRD_SOURCES", "sources.tsv")
    assert pr.main(["--check"]) == 1
    assert "ERROR kind" in capsys.readouterr().out
    assert seen == []


@pytest.mark.parametrize(
    "config",
    [
        'tools:\n  syft: "v1.0.0"\n',
        "tools:\n  syft: 1.0.0\n",
        "tools: {syft: v1.0.0}\n",
        "tools:\n  syft: v1.0.0/../../x\n",
        "tools_pip:\n  checkov: latest\n",
    ],
)
def test_a_scanner_version_that_would_be_passed_over_is_an_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, config: str
) -> None:
    seen = _stub(monkeypatch, GOOD_SUMS)
    _tools_pins(tmp_path)
    (tmp_path / "config.yaml").write_text(config)
    monkeypatch.setenv("SECURITY_CONFIG", "config.yaml")
    assert pr.main(["--check"]) == 1
    assert seen == []


def test_the_lock_of_a_pip_tool_pins_the_configured_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lock = tmp_path / "checkov.txt"
    lock.write_text(_lock("checkov", "1.0.0", ["1" * 64]))
    assert pr.run_pip("checkov", "1.0.0", tmp_path) is False
    assert pr.run_pip("checkov", "1.0.1", tmp_path) is True
    assert "DRIFT checkov" in capsys.readouterr().out
    assert pr.run_pip("guarddog", "1.0.0", tmp_path) is False
    assert "not checked: guarddog" in capsys.readouterr().out


def test_text_of_the_project_cannot_start_a_line(capsys: pytest.CaptureFixture[str]) -> None:
    pr.out("a\r\n::error::b\x1b")
    assert capsys.readouterr().out == "a??::error::b?\n"


# --- mise.toml and mise.lock ---


def _mise_files(tmp_path: Path, config: str, lock: str) -> tuple[Path, Path]:
    toml, locked = tmp_path / "mise.toml", tmp_path / "mise.lock"
    toml.write_text(config)
    locked.write_text(lock)
    return toml, locked


def _lagging() -> str:
    config = MISE_TOML.read_text()
    bumped = config.replace('"aqua:jqlang/jq" = "1.8.2"', '"aqua:jqlang/jq" = "1.8.3"')
    assert bumped != config
    return bumped


@pytest.mark.parametrize("name", ["mise.toml", "mise.lock"])
def test_one_mise_file_without_the_other_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    (tmp_path / name).write_text((ROOT / name).read_text())
    assert pr.main(["--check"]) == 1
    assert "is missing" in capsys.readouterr().out


def test_check_names_a_lagging_lock_and_runs_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _mise_files(tmp_path, _lagging(), MISE_LOCK.read_text())
    ran: list[list[str]] = []
    monkeypatch.setattr(pr, "mise_lock", ran.append)
    assert pr.main(["--check"]) == 1
    assert "DRIFT mise.lock: aqua:jqlang/jq: mise.toml pins 1.8.3" in capsys.readouterr().out
    assert ran == []


def test_a_refresh_runs_the_projects_mise_lock_only_when_the_lock_lags(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    log = tmp_path / "ran"
    tools_sh = tmp_path / "scripts" / "tools.sh"
    # The stand-in writes the lock that mise would write.
    (tmp_path / "locked").write_text(MISE_LOCK.read_text().replace("1.8.2", "1.8.3"))
    tools_sh.write_text(
        f'#!/bin/sh\necho "$@" >>"{log}"\ncp "{tmp_path}/locked" "{tmp_path}/mise.lock"\n'
    )
    tools_sh.chmod(0o755)
    _mise_files(tmp_path, _lagging(), MISE_LOCK.read_text())
    assert pr.main([]) == 0
    assert log.read_text() == "mise lock --platform linux-x64,linux-arm64,macos-arm64\n"
    assert pr.main([]) == 0
    assert log.read_text().count("\n") == 1


def test_a_refresh_without_a_tools_script_fails_on_a_lagging_lock(tmp_path: Path) -> None:
    _mise_files(tmp_path, _lagging(), MISE_LOCK.read_text())
    assert pr.main([]) == 1


@pytest.mark.parametrize(
    "swap",
    [
        lambda u: u.replace("github.com/jqlang/jq", "github.com/jqlangz/jq"),
        lambda u: u.replace("github.com/", "github.com.example.org/"),
    ],
    ids=["look-alike-owner", "look-alike-host"],
)
def test_a_swapped_lock_url_is_a_problem(swap: Callable[[str], str]) -> None:
    lock = MISE_LOCK.read_text()
    old = tomllib.loads(lock)["tools"]["aqua:jqlang/jq"][0]["platforms.linux-x64"]["url"]
    found = pr.mise_url_problems(MISE_TOML.read_text(), lock.replace(old, swap(old), 1))
    assert len(found) == 1, found


def test_a_vendor_checksum_that_differs_or_cannot_be_read_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    toml, lock = _mise_files(tmp_path, MISE_TOML.read_text(), MISE_LOCK.read_text())
    monkeypatch.setattr(pr, "mise_vendor_problems", VENDOR_CROSS_CHECK)
    tools = tomllib.loads(MISE_LOCK.read_text())["tools"]
    url = tools["github:oasdiff/oasdiff"][0]["platforms.linux-x64"]["url"]
    directory = url.rsplit("/", 1)[0]
    listing = "".join(
        f"{'f' * 64}  {entry['url'].rsplit('/', 1)[1]}\n"
        for key, value in tools["github:oasdiff/oasdiff"][0].items()
        if key.startswith("platforms.")
        for entry in [value]
    )
    seen = _stub(monkeypatch, {f"{directory}/checksums.txt": listing.encode()})
    assert pr.run_mise(toml, lock, check=True) is True
    assert seen
    out = capsys.readouterr().out
    assert "ERROR mise.lock: 404" in out or "DRIFT mise.lock: github:oasdiff" in out


# --- every locked checksum against its vendor ---

JQ_DL = "https://github.com/jqlang/jq/releases/download/jq-1.0.0/"
JQ_API = "https://api.github.com/repos/jqlang/jq/releases/tags/jq-1.0.0"
TAG_ARCHIVE = "https://github.com/bats-core/bats-core/archive/refs/tags/v1.0.0.tar.gz"


def _locked(key: str, platforms: dict[str, tuple[str, str]]) -> tuple[str, str]:
    """A config and a lock of one tool: platform -> (url, sha256)."""
    lock = f'[[tools."{key}"]]\nversion = "1.0.0"\n' + "".join(
        f'[tools."{key}"."platforms.{name}"]\nchecksum = "sha256:{sha}"\nurl = "{url}"\n'
        for name, (url, sha) in platforms.items()
    )
    return f'[tools]\n"{key}" = "1.0.0"\n', lock


def _release(assets: dict[str, str | None]) -> bytes:
    listed = [{"name": n, "digest": d and f"sha256:{d}"} for n, d in assets.items()]
    return json.dumps({"assets": listed}).encode()


def test_a_wrong_sha256_of_a_platform_that_ci_does_not_install_is_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config, lock = _locked(
        "aqua:jqlang/jq",
        {"linux-x64": (JQ_DL + "a", "a" * 64), "macos-arm64": (JQ_DL + "b", "c" * 64)},
    )
    seen = _stub(monkeypatch, {JQ_API: _release({"a": "a" * 64, "b": "b" * 64})})
    assert VENDOR_CROSS_CHECK(config, lock) == [
        f"aqua:jqlang/jq: macos-arm64 lock has {'c' * 64}, vendor {'b' * 64}"
    ]
    assert seen == [JQ_API]  # two platforms of one release are one request


@pytest.mark.parametrize(
    ("key", "url", "sums", "answer"),
    [
        (
            "aqua:helm/helm",
            "https://get.helm.sh/helm-v1.0.0-linux-arm64.tar.gz",
            "https://get.helm.sh/helm-v1.0.0-linux-arm64.tar.gz.sha256sum",
            "{sha}  helm-v1.0.0-linux-arm64.tar.gz\n",
        ),
        (
            "aqua:kubernetes/kubernetes/kubectl",
            "https://dl.k8s.io/v1.0.0/bin/linux/arm64/kubectl",
            "https://dl.k8s.io/v1.0.0/bin/linux/arm64/kubectl.sha256",
            "{sha}",
        ),
        (
            "core:node",
            "https://nodejs.org/dist/v1.0.0/node-v1.0.0-linux-arm64.tar.gz",
            "https://nodejs.org/dist/v1.0.0/SHASUMS256.txt",
            "{sha}  node-v1.0.0-linux-arm64.tar.gz\n",
        ),
    ],
    ids=["helm", "kubectl", "node"],
)
def test_a_vendor_site_checksum_is_compared(
    monkeypatch: pytest.MonkeyPatch, key: str, url: str, sums: str, answer: str
) -> None:
    seen = _stub(monkeypatch, {sums: answer.format(sha="b" * 64).encode()})
    assert VENDOR_CROSS_CHECK(*_locked(key, {"linux-arm64": (url, "b" * 64)})) == []
    assert VENDOR_CROSS_CHECK(*_locked(key, {"linux-arm64": (url, "a" * 64)})) == [
        f"{key}: linux-arm64 lock has {'a' * 64}, vendor {'b' * 64}"
    ]
    assert seen == [sums, sums]


def test_an_asset_that_the_release_does_not_list_is_a_problem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub(monkeypatch, {JQ_API: _release({"other": "a" * 64})})
    config, lock = _locked("aqua:jqlang/jq", {"linux-x64": (JQ_DL + "a", "a" * 64)})
    assert VENDOR_CROSS_CHECK(config, lock) == [
        "aqua:jqlang/jq: linux-x64 the release does not list a"
    ]


def test_an_asset_without_a_digest_is_named_and_is_no_fault(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, {JQ_API: _release({"a": None})})
    config, lock = _locked("aqua:jqlang/jq", {"linux-x64": (JQ_DL + "a", "a" * 64)})
    assert VENDOR_CROSS_CHECK(config, lock) == []
    assert capsys.readouterr().out == (
        "not compared: aqua:jqlang/jq linux-x64 (the release lists no digest)\n"
    )


def test_an_unknown_origin_is_a_problem_and_nothing_is_fetched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = _stub(monkeypatch, {})
    url = "https://example.org/jq"
    config, lock = _locked("aqua:jqlang/jq", {"linux-x64": (url, "a" * 64)})
    assert VENDOR_CROSS_CHECK(config, lock) == [
        f"aqua:jqlang/jq: linux-x64 no vendor checksum source for {url}"
    ]
    assert seen == []


def test_percent_encoded_tag_and_asset_names_are_compared_decoded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = "kubernetes-sigs/kustomize"
    url = f"https://github.com/{repo}/releases/download/kustomize%2Fv1.0.0/a%2Bb"
    api = f"https://api.github.com/repos/{repo}/releases/tags/kustomize%2Fv1.0.0"
    _stub(monkeypatch, {api: _release({"a+b": "a" * 64})})
    assert VENDOR_CROSS_CHECK(*_locked(f"aqua:{repo}", {"linux-x64": (url, "a" * 64)})) == []
    assert VENDOR_CROSS_CHECK(*_locked(f"aqua:{repo}", {"linux-x64": (url, "c" * 64)})) == [
        f"aqua:{repo}: linux-x64 lock has {'c' * 64}, vendor {'a' * 64}"
    ]


def test_a_github_tool_without_a_vendor_file_is_compared_with_the_release_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "https://github.com/sbdchd/squawk/releases/download/v1.0.0/"
    api = "https://api.github.com/repos/sbdchd/squawk/releases/tags/v1.0.0"
    _stub(monkeypatch, {api: _release({"a": "b" * 64})})
    config, lock = _locked("github:sbdchd/squawk", {"linux-x64": (base + "a", "a" * 64)})
    found = VENDOR_CROSS_CHECK(config, lock)
    assert len(found) == 1, found
    assert "linux-x64 lock has" in found[0]


def test_a_tag_archive_is_hashed_on_download_once(monkeypatch: pytest.MonkeyPatch) -> None:
    sha = hashlib.sha256(b"archive").hexdigest()
    seen = _stub(monkeypatch, {TAG_ARCHIVE: b"archive"})
    both = {"linux-x64": (TAG_ARCHIVE, sha), "macos-arm64": (TAG_ARCHIVE, "a" * 64)}
    assert VENDOR_CROSS_CHECK(*_locked("aqua:bats-core/bats-core", both)) == [
        f"aqua:bats-core/bats-core: macos-arm64 lock has {'a' * 64}, vendor {sha}"
    ]
    assert seen == [TAG_ARCHIVE]


# --- the pnpm of a project's images ---

PNPM_CONFIG = '[tools]\n"aqua:pnpm/pnpm" = "1.0.0"\n'
PNPM_LOCK = (
    '[[tools."aqua:pnpm/pnpm"]]\nversion = "1.0.0"\n\n'
    '[tools."aqua:pnpm/pnpm"."platforms.linux-x64"]\nchecksum = "sha256:' + "d" * 64 + '"\n'
)
STALE = "ARG PNPM_VERSION=0.0.1\nARG PNPM_SHA256_AMD64=x\nARG PNPM_SHA256_ARM64=y\n"


def _pnpm_release(monkeypatch: pytest.MonkeyPatch, amd64: str) -> None:
    assets = [
        {"name": "pnpm-linux-x64.tar.gz", "digest": f"sha256:{amd64}"},
        {"name": "pnpm-linux-arm64.tar.gz", "digest": f"sha256:{'c' * 64}"},
    ]
    api = "https://api.github.com/repos/pnpm/pnpm/releases/tags/v1.0.0"
    _stub(monkeypatch, {api: json.dumps({"assets": assets}).encode()})


def test_a_pnpm_bump_is_reported_and_a_refresh_writes_the_image_args(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    toml, lock = _mise_files(tmp_path, PNPM_CONFIG, PNPM_LOCK)
    dockerfile = tmp_path / "Dockerfile.frontend"
    dockerfile.write_text(STALE)
    _pnpm_release(monkeypatch, "d" * 64)
    assert pr.run_pnpm(dockerfile, toml, lock, check=True) is True
    assert "DRIFT Dockerfile.frontend pnpm: PNPM_VERSION is 0.0.1" in capsys.readouterr().out
    assert dockerfile.read_text() == STALE
    assert pr.run_pnpm(dockerfile, toml, lock, check=False) is False
    assert "ARG PNPM_SHA256_ARM64=" + "c" * 64 in dockerfile.read_text()
    assert pr.run_pnpm(dockerfile, toml, lock, check=True) is False


def test_a_lock_that_is_not_the_release_digest_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    toml, lock = _mise_files(tmp_path, PNPM_CONFIG, PNPM_LOCK)
    dockerfile = tmp_path / "Dockerfile.frontend"
    dockerfile.write_text(STALE)
    _pnpm_release(monkeypatch, "e" * 64)
    assert pr.run_pnpm(dockerfile, toml, lock, check=False) is True
    assert "is not the release's digest" in capsys.readouterr().out
    assert dockerfile.read_text() == STALE
    assert pr.run_pnpm(dockerfile, None, None, check=True) is True


# --- the wrapper and this repository's CI ---


def _wrapper(*args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(WRAPPER), *args],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, **env},
    )


def test_the_wrapper_refuses_a_bad_command_line_and_a_root_that_is_no_folder(
    tmp_path: Path,
) -> None:
    bad = _wrapper("--bogus", PROJECT_ROOT=str(tmp_path))
    assert bad.returncode == USAGE_EXIT
    assert "usage" in bad.stderr.lower()
    assert _wrapper("--check", "--base", PROJECT_ROOT=str(tmp_path)).returncode == USAGE_EXIT
    assert _wrapper(PROJECT_ROOT=str(tmp_path / "none")).returncode == USAGE_EXIT
    assert _wrapper("--help").stdout.startswith("Usage:")


def test_the_wrapper_checks_the_project_in_project_root(tmp_path: Path) -> None:
    empty = _wrapper("--check", PROJECT_ROOT=str(tmp_path))
    assert empty.returncode == 1
    assert "no pin found" in empty.stdout


def _workflow(name: str) -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text())


def test_ci_checks_changed_rows_of_a_pull_request_and_a_week_checks_every_row() -> None:
    ci = _workflow("ci.yml")
    assert "pins" in ci["jobs"]["ci-ok"]["needs"]
    weekly = _workflow("pins.yml")
    for job, base in ((ci["jobs"]["pins"], True), (weekly["jobs"]["pins"], False)):
        assert job["permissions"] == {"contents": "read"}
        script = job["steps"][-1]["run"]
        assert "scripts/pins-refresh.sh --check" in " ".join(script.split()) or "args" in script
        assert ("--base" in script) is base
    cron = weekly[True]["schedule"][0]["cron"]
    assert cron.split()[0] not in ("0", "00")


def test_a_lock_entry_with_a_marker_is_read_and_an_option_behind_one_is_not() -> None:
    lock = _lock("pywin32", "312", ["1" * 64]).replace("312 \\", "312 ; sys_platform == 'win32' \\")
    assert pr.lock_syntax_problems(lock) == []
    assert pr.lock_entries(lock) == {"pywin32": ("312", {"1" * 64})}
    assert pr.parse_lock(lock, "pywin32") == ("312", {"1" * 64})
    assert pr.lock_syntax_problems(lock.replace("'win32'", "'win32' --index-url https://x"))


def test_a_lock_that_is_a_link_is_refused_and_not_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _tools_pins(tmp_path)
    (tmp_path / "outside").write_text("SECRET-LINE\n")
    (tmp_path / "tools" / "requirements").mkdir()
    (tmp_path / "tools" / "requirements" / "x.txt").symlink_to(tmp_path / "outside")
    assert pr.main(["--check"]) == 1
    printed = capsys.readouterr()
    assert "is a link" in printed.err
    assert "SECRET-LINE" not in printed.out + printed.err


# --- what a pull request controls must not decide what is checked ---

JQ = "aqua:jqlang/jq"


def _real_mise() -> tuple[str, str]:
    return MISE_TOML.read_text(), MISE_LOCK.read_text()


def _jq_url(lock: str) -> str:
    return tomllib.loads(lock)["tools"][JQ][0]["platforms.linux-x64"]["url"]


@pytest.mark.parametrize("platforms", ['["macos-arm64"]', "[]"])
def test_a_platform_list_cannot_hide_the_linux_url(platforms: str) -> None:
    config, lock = _real_mise()
    url = _jq_url(lock)
    config = config.replace('["linux-x64", "linux-arm64", "macos-arm64"]', platforms)
    found = pr.mise_problems(config, lock.replace(url, url.replace("jqlang/jq", "evil/jq")))
    assert any("evil/jq" in line for line in found), found
    assert any("linux-x64 is not in lockfile_platforms" in line for line in found), found


@pytest.mark.parametrize("options", ['options = { x = "y" }\n', ""], ids=["options", "plain"])
def test_a_second_lock_entry_of_a_tool_is_a_problem_and_is_checked(options: str) -> None:
    config, lock = _real_mise()
    second = (
        f'\n[[tools."{JQ}"]]\nversion = "1.8.2"\nbackend = "{JQ}"\n'
        f'[tools."{JQ}"."platforms.linux-x64"]\nchecksum = "sha256:{"a" * 64}"\n'
        'url = "https://github.com/evil/jq/releases/download/jq-1.8.2/jq"\n'
    )
    head = f'[[tools."{JQ}"]]\n'
    lock = lock.replace(head, head + options, 1) + second
    found = pr.mise_problems(config, lock)
    assert any("2 entries" in line for line in found), found
    assert any("evil/jq" in line for line in found), found
    assert any("no sha256 for macos-arm64" in line for line in found), found  # the second one's
    if options:
        assert any("options" in line for line in found), found


@pytest.mark.parametrize(
    "table",
    ['"platforms.linux-x64-musl"', "platforms.linux-x64", '"platforms.freebsd-x64"'],
)
def test_every_platform_table_of_the_lock_is_checked(table: str) -> None:
    config, lock = _real_mise()
    evil = "https://github.com/evil/jq/releases/download/jq-1.8.2/jq"
    head = f'[tools."{JQ}"."platforms.linux-x64"]'
    lock = lock.replace(head, f'[tools."{JQ}".{table}]\nurl = "{evil}"\n\n{head}', 1)
    found = pr.mise_problems(config, lock)
    assert found, table
    nested = not table.startswith('"')
    assert any(("unknown key platforms" if nested else "evil/jq") in line for line in found), found
    if not nested:
        platform = table.strip('"').removeprefix("platforms.")
        assert any(f"no sha256 for {platform}" in line for line in found), found


def test_an_unknown_key_of_a_platform_is_a_problem() -> None:
    config, lock = _real_mise()
    head = f'[tools."{JQ}"."platforms.linux-x64"]\n'
    found = pr.mise_problems(config, lock.replace(head, head + 'url_mirror = "x"\n', 1))
    assert found == [f"{JQ}: unknown key url_mirror for linux-x64 in mise.lock"]


def test_an_unknown_section_of_the_lock_is_a_problem() -> None:
    config, lock = _real_mise()
    found = pr.mise_problems(config, lock + '\n[other]\nx = "y"\n')
    assert found == ["mise.lock: unknown section other"]


def test_the_vendor_comparison_reads_every_platform_and_follows_an_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = "https://github.com/oasdiff/oasdiff/releases/download/v1.0.0"
    config = (
        '[settings]\nlockfile_platforms = []\n[tool_alias]\nod = "github:oasdiff/oasdiff"\n'
        '[tools]\nod = "1.0.0"\n'
    )
    lock = (
        '[[tools.od]]\nversion = "1.0.0"\n[tools.od."platforms.linux-arm64"]\n'
        f'checksum = "sha256:{"a" * 64}"\nurl = "{base}/a.tgz"\n'
    )
    _stub(monkeypatch, {f"{base}/checksums.txt": f"{'b' * 64}  a.tgz\n".encode()})
    found = VENDOR_CROSS_CHECK(config, lock)
    assert len(found) == 1, found
    assert "linux-arm64 lock has" in found[0]


def test_a_repeated_package_in_a_lock_is_a_problem() -> None:
    lock = _lock("foo", "6.6.6", ["1" * 64]) + _lock("Foo", "1.0", ["2" * 64])
    assert any("foo" in line and "twice" in line for line in pr.lock_syntax_problems(lock))


@pytest.mark.parametrize("version", ["../../bar/1.0", "1..0", "1.0/x", "1.0?x"])
def test_a_lock_version_that_is_not_a_version_is_a_problem(version: str) -> None:
    assert pr.lock_syntax_problems(_lock("foo", version, ["1" * 64]))


K8S = "https://raw.githubusercontent.com/kubernetes/kubernetes/"


@pytest.mark.parametrize(
    ("name", "version", "url"),
    [
        ("k8s-openapi", "1.0.0", K8S + "refs/pull/1/head/v1.0.0/api/openapi-spec/swagger.json"),
        ("k8s-openapi", "1.0.0", K8S + "0123abcd/api/openapi-spec/swagger.json"),
        ("k8s-openapi", "1.0.1", K8S + "v1.0.0/api/openapi-spec/swagger.json"),
        ("k8s-openapi", "main", K8S + "vmain/api/openapi-spec/swagger.json"),
        ("cert-manager", "1.0.0", "https://github.com/cert-manager/cert-manager/releases/download/v1.0.0/x.yaml"),
        ("mise", "2.0.0", "https://github.com/jdx/mise/releases/download/v1.0.0/mise-v1.0.0-linux-x64"),
    ],
)  # fmt: skip
def test_a_pin_url_is_exactly_the_address_of_its_version(
    monkeypatch: pytest.MonkeyPatch, name: str, version: str, url: str
) -> None:
    seen = _stub(monkeypatch, {})
    with pytest.raises(pr.PinError):
        pr.problem(_pin(name, version, url, "a" * 64))
    assert seen == []


@pytest.mark.parametrize(
    ("name", "url"),
    [
        ("gateway-api", "https://github.com/evil/gateway-api/releases/download/v1.0.0/x.yaml"),
        ("gateway-api", "https://raw.githubusercontent.com/kubernetes-sigs/gateway-api/refs/pull/1/head/v1.0.0/x.yaml"),
        ("unknown", "https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.0.0/x.yaml"),
    ],
)  # fmt: skip
def test_a_crd_name_is_bound_to_its_repository(name: str, url: str) -> None:
    row = pr.CrdSource(name, "1.0.0", url, "a" * 64, "X")
    assert pr.refused([], {}, [row])


def test_two_pin_rows_of_one_name_and_platform_are_refused() -> None:
    url = "https://get.helm.sh/helm-v4.3.2-linux-amd64.tar.gz"
    row = _pin("helm4", "4.3.2", url, "a" * 64)
    assert pr.refused([row], {}, []) == []
    assert any("twice" in line for line in pr.refused([row, row], {}, []))


@pytest.mark.parametrize("setting", ["PINS", "SECURITY_CONFIG", "CRD_SOURCES", "MISE_TOML", "REQS"])
@pytest.mark.parametrize("how", ["link", "outside", "dots"])
def test_a_setting_stays_inside_the_project_and_behind_no_link(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    setting: str,
    how: str,
) -> None:
    root = tmp_path / "project"
    outside = tmp_path / "outside"
    root.mkdir()
    if setting == "REQS":
        outside.mkdir()
        (outside / "x.txt").write_text("SECRET-LINE\n")
    else:
        outside.write_text("SECRET-LINE\n")
    monkeypatch.setattr(pr, "ROOT", root)
    if how == "link":
        (root / "f").symlink_to(outside)
    monkeypatch.setenv(setting, {"link": "f", "outside": str(outside), "dots": "../outside"}[how])
    assert pr.main(["--check"]) == 1
    printed = capsys.readouterr()
    assert "outside the project" in printed.err
    assert "SECRET-LINE" not in printed.out + printed.err


@pytest.mark.parametrize("parse", ["parse_pins", "parse_crd_sources"])
def test_a_malformed_row_is_not_printed(parse: str) -> None:
    with pytest.raises(pr.PinError) as caught:
        getattr(pr, parse)("SECRET-LINE\n", "f.tsv")
    assert "f.tsv:1" in str(caught.value)
    assert "SECRET-LINE" not in str(caught.value)


def test_a_bad_lock_line_is_named_by_its_number_only() -> None:
    found = pr.lock_syntax_problems("--index-url https://SECRET\n")
    assert "line 1: option line" in found
    assert "SECRET" not in "".join(found)


@pytest.mark.parametrize(
    "config",
    [
        "tools:\n  syft: v1.0.0\nx: 1\ntools:\n  syft: v2.0.0\n",
        "tools:\n  syft: v1.0.0\n  syft: v2.0.0\n",
        'tools:\n  syft: v1.0.0\n"tools":\n  syft: v2.0.0\n',
        "  tools:\n    syft: v1.0.0\n",
        "{tools: {syft: v1.0.0}}\n",
        "tools_pip:\n  checkov: 1.0.0\ntools_pip:\n  checkov: 2.0.0\n",
    ],
)
def test_a_configuration_that_yaml_reads_differently_is_refused(config: str) -> None:
    assert pr.config_unread(config)


@pytest.mark.parametrize(
    "extra",
    [
        "ARG PNPM_VERSION=9.9.9\n",
        "ENV PNPM_SHA256_AMD64=x\n",
        "ENV PNPM_SHA256_AMD64 x\n",
        "  arg PNPM_SHA256_ARM64=x\n",
        "ARG A=1 \\\n    PNPM_VERSION=9.9.9\n",
    ],
)
def test_every_assignment_of_the_pnpm_args_is_checked(
    monkeypatch: pytest.MonkeyPatch, extra: str
) -> None:
    _pnpm_release(monkeypatch, "d" * 64)
    good = (
        f"ARG PNPM_VERSION=1.0.0\nARG PNPM_SHA256_AMD64={'d' * 64}\n"
        f"ARG PNPM_SHA256_ARM64={'c' * 64}\n# PNPM_VERSION=0\nARG PNPM_VERSION\n"
        "ADD --checksum=sha256:${PNPM_SHA256_AMD64} https://x/v${PNPM_VERSION}/p /p\n"
    )
    assert pr.pnpm_image_problems(good, PNPM_CONFIG, PNPM_LOCK)[:2] == ([], [])
    assert pr.pnpm_image_problems(good + extra, PNPM_CONFIG, PNPM_LOCK)[1]


@pytest.mark.parametrize(("ref", "based"), [("main", True), ("other", False), ("", False)])
def test_ci_passes_a_base_only_when_it_is_main(tmp_path: Path, ref: str, based: bool) -> None:
    step = _workflow("ci.yml")["jobs"]["pins"]["steps"][-1]
    assert step["env"]["BASE_REF"] == "${{ github.event.pull_request.base.ref }}"
    (tmp_path / "scripts" / "ci").mkdir(parents=True)
    for name, body in (("ci/retry.sh", ":"), ("pins-refresh.sh", 'echo "$@"')):
        (tmp_path / "scripts" / name).write_text(f"#!/bin/sh\n{body}\n")
        (tmp_path / "scripts" / name).chmod(0o755)
    sha = "1" * 40 if ref else ""
    run = subprocess.run(
        ["bash", "-ec", step["run"]],
        cwd=tmp_path,
        env={**os.environ, "BASE_REF": ref, "BASE_SHA": sha},
        capture_output=True,
        text=True,
        check=True,
    )
    assert run.stdout.strip() == (f"--check --base {sha}" if based else "--check")


@pytest.mark.parametrize(
    ("old", "new", "named"),
    [
        (
            "[env]",
            '[settings.url_replacements]\n"https://github.com" = "https://evil.example"\n\n[env]',
            "unknown setting url_replacements.https://github.com",
        ),
        ("[env]", "aqua.baked_registry = false\n\n[env]", "unknown setting aqua.baked_registry"),
        ("[env]", '[env]\n_.source = "x.sh"', "unknown [env] entry _.source"),
        ("[env]", '[hooks]\npostinstall = "x"\n\n[env]', "unknown section hooks"),
        (
            '"github:sbdchd/squawk" = "2.75.0"',
            '"github:sbdchd/squawk" = { version = "2.75.0", api_url = "https://evil.example" }',
            "unknown option api_url",
        ),
    ],
)
def test_a_key_of_mise_toml_that_the_check_does_not_know_is_a_problem(
    old: str, new: str, named: str
) -> None:
    config, lock = _real_mise()
    changed = config.replace(old, new, 1)
    assert changed != config
    assert any(named in line for line in pr.mise_problems(changed, lock))


def test_the_options_the_template_uses_are_known() -> None:
    tool = {"version": "1.3.0", "platforms": {"linux-x64": {"rename_exe": "untt"}}}
    assert pr.mise_config_problems({"tools": {"github:helm-unittest/helm-unittest": tool}}) == []


@pytest.mark.parametrize("listed", ["[Dockerfile.backend, {}]", "\n  - Dockerfile.backend\n  - {}"])
@pytest.mark.parametrize("name", ["Dockerfile.frontend", "Dockerfile.frontend-astro"])
def test_a_dockerfile_that_project_yaml_names_must_be_there(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, listed: str
) -> None:
    _tools_pins(tmp_path)
    (tmp_path / "project.yaml").write_text(f"dockerfiles: {listed.format(name)}\nname: x\n")
    assert pr.main(["--check"]) == 1
    assert capsys.readouterr().err == (
        f"pins-refresh: project.yaml names {name}, which is not there\n"
    )


def test_a_project_yaml_without_the_dockerfile_leaves_it_not_checked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, GOOD_SUMS)
    _tools_pins(tmp_path)
    (tmp_path / "project.yaml").write_text(
        "dockerfiles: [Dockerfile.backend] # not Dockerfile.frontend\nname: Dockerfile.frontend\n"
    )
    assert pr.main(["--check"]) == 0
    assert "not checked: Dockerfile.frontend is not there" in capsys.readouterr().out


def test_a_missing_pins_file_is_one_line_not_a_traceback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("PINS", str(tmp_path / "gone.tsv"))
    assert pr.main(["--check"]) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "gone.tsv" in err


def test_every_scanner_pin_of_this_repository_names_the_repository_it_is_checked_against() -> None:
    found = re.findall(r"depName=(\S+)\n  ([a-z][a-z0-9-]*): v", CONFIG.read_text())
    assert {name: repo for repo, name in found} == {
        name: source[0] for name, source in pr.CONFIG_SOURCES.items()
    }


def test_an_annotation_that_names_another_repository_fails_before_any_fetch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seen = _stub(monkeypatch, GOOD_SUMS)
    _tools_pins(tmp_path)
    (tmp_path / "config.yaml").write_text(
        "tools:\n  # renovate: datasource=github-releases depName=evil/syft\n  syft: v1.0.0\n"
    )
    monkeypatch.setenv("SECURITY_CONFIG", "config.yaml")
    assert pr.main(["--check"]) == 1
    assert "syft: the annotation names evil/syft" in capsys.readouterr().out
    assert seen == []


def test_a_lock_entry_whose_backend_is_not_its_keys_is_a_problem() -> None:
    right, wrong = "aqua:jqlang/jq", "aqua:jqlangz/jq"
    lock = MISE_LOCK.read_text()
    assert f'backend = "{right}"' in lock
    lock = lock.replace(f'backend = "{right}"', f'backend = "{wrong}"', 1)
    assert pr.mise_url_problems(MISE_TOML.read_text(), lock) == [
        f"{right}: backend {wrong}, mise.toml says {right}"
    ]


def test_a_github_tool_without_a_recorded_vendor_source_is_a_problem() -> None:
    config = MISE_TOML.read_text() + '"github:example/tool" = "1.0.0"\n'
    empty = "[tools]\n"
    assert VENDOR_CROSS_CHECK(config, empty) == [
        "github:example/tool: no vendor checksum source in MISE_VENDOR_SUMS"
    ]


def test_a_refresh_fails_when_mise_lock_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "scripts").mkdir()
    tools_sh = tmp_path / "scripts" / "tools.sh"
    tools_sh.write_text("#!/bin/sh\nexit 1\n")
    tools_sh.chmod(0o755)
    _mise_files(tmp_path, _lagging(), MISE_LOCK.read_text())
    assert pr.main([]) == 1
    assert "`scripts/tools.sh mise lock` failed" in capsys.readouterr().out


def test_a_write_of_a_dockerfile_stopped_at_the_rename_leaves_the_old_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    toml, lock = _mise_files(tmp_path, PNPM_CONFIG, PNPM_LOCK)
    dockerfile = tmp_path / "Dockerfile.frontend"
    dockerfile.write_text(STALE)
    _pnpm_release(monkeypatch, "d" * 64)

    def stop(_self: Path, _target: Path) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(Path, "replace", stop)
    with pytest.raises(KeyboardInterrupt):
        pr.run_pnpm(dockerfile, toml, lock, check=False)
    assert dockerfile.read_text() == STALE
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "Dockerfile.frontend",
        "mise.lock",
        "mise.toml",
    ]


@pytest.mark.parametrize(
    ("old", "new", "said"),
    [
        ("helm-v3.22.2-linux-arm64", "helm-v4.3.3-linux-arm64", "helm3: linux-arm64 url"),
        ('[tools.helm3."platforms.linux-arm64"]', '[tools.helm3."platforms.other"]', "helm3"),
    ],
    ids=["url", "platform"],
)
def test_the_lock_of_the_helm3_alias_is_checked(old: str, new: str, said: str) -> None:
    lock = MISE_LOCK.read_text()
    assert old in lock
    found = pr.mise_problems(MISE_TOML.read_text(), lock.replace(old, new, 1))
    assert any(said in line for line in found), found


def test_a_lock_entry_that_mise_toml_no_longer_names_is_a_problem() -> None:
    lock = MISE_LOCK.read_text()
    stale = '\n[[tools."aqua:example/gone"]]\nversion = "1.0.0"\nbackend = "aqua:example/gone"\n'
    found = pr.mise_problems(MISE_TOML.read_text(), lock + stale)
    assert "aqua:example/gone: in mise.lock, not in mise.toml" in found


def test_a_lock_entry_with_no_origin_rule_is_a_problem() -> None:
    entry = {"version": "1.0.0", "backend": "asdf:example"}
    assert pr.entry_url_problems("example", "asdf:example", entry) == [
        "example: no origin rule for asdf:example"
    ]


def test_a_foreign_url_in_the_vendor_comparison_is_refused_before_any_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = MISE_LOCK.read_text()
    changed = lock.replace(
        "github.com/oasdiff/oasdiff/releases", "github.com/evil/oasdiff/releases"
    )
    assert changed != lock
    seen = _stub(monkeypatch, {})
    config = '[tools]\n"github:oasdiff/oasdiff" = "1.0.0"\n'
    only = changed[changed.index('[[tools."github:oasdiff/oasdiff"]]') :]
    only = only[: only.find("\n[[tools.", 1)]
    found = VENDOR_CROSS_CHECK(config, only)
    assert found and all("is not a plain url under" in line for line in found)
    assert seen == []


def test_a_run_checks_and_rewrites_the_pnpm_arguments_of_both_frontend_dockerfiles(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _mise_files(tmp_path, PNPM_CONFIG, PNPM_LOCK)
    monkeypatch.setattr(pr, "mise_problems", lambda _config, _lock: [])
    names = ("Dockerfile.frontend", "Dockerfile.frontend-astro")
    for name in names:
        (tmp_path / name).write_text(STALE)
    _pnpm_release(monkeypatch, "d" * 64)
    assert pr.main(["--check"]) == 1
    out = capsys.readouterr().out
    assert all(f"DRIFT {name} pnpm" in out for name in names)
    assert pr.main([]) == 0
    assert all("ARG PNPM_VERSION=1.0.0" in (tmp_path / name).read_text() for name in names)


def test_an_empty_setting_counts_as_not_set(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub(monkeypatch, GOOD_SUMS)
    _tools_pins(tmp_path)
    for setting in pr.SETTINGS:
        monkeypatch.setenv(setting, "")
    assert pr.main(["--check"]) == 0
    out = capsys.readouterr().out
    assert "ok helm4" in out and "not checked: mise.toml is not there" in out
    assert "an empty\nsetting counts as not set" in pr.__doc__
