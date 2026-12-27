#!/usr/bin/env python3
"""Refresh or check a project's pinned checksums against what each vendor publishes.

  pins-refresh.sh [name...]
      write the vendor checksum for every pin that differs
  pins-refresh.sh --check [--base REF] [name...]
      read-only: exit 1, naming each pin, on any difference

The project is PROJECT_ROOT (default: the current folder). The pin sources, each where its setting
says (a path in the project; the default in brackets). A project may lack any of them: a default
that is not there is named as "not checked", a setting that names nothing is an error, an empty
setting counts as not set (a workflow input that was not given), and a run that finds no pin at
all is an error.
  * PINS [tools/pins.tsv]: the recorded sha256 must equal the vendor's published one for that
    exact version and url; `uv:` rows must have a hashed lock in REQS pinning the same version.
  * REQS [tools/requirements]: every entry of every hashed lock matches PyPI's published hashes
    and is 7 days old; the lock of a tool under `tools_pip` of SECURITY_CONFIG pins that version.
  * MISE_TOML and MISE_LOCK [mise.toml, mise.lock]: the lock pins every tool at the version
    mise.toml says, with a sha256 for each locked platform, from the origin its key implies.
    Every sha256 is compared with the vendor's: its checksum file (github: tools, helm, kubectl,
    node), else the release asset's digest; a tag archive is hashed on download. A refresh runs
    the project's `scripts/tools.sh mise lock` when the lock lags; --check runs nothing of the
    project.
  * SECURITY_CONFIG [infra/security/config.yaml]: the vendor still publishes a checksum for each
    pinned scanner release (tools-install.sh reads it at install time, so nothing is recorded); a
    Renovate annotation of a pin names the repository the checksum comes from.
  * CRD_SOURCES [charts/app/ci/crds/sources.tsv]: the recorded sha256 is that of the file at the
    row's version.
  * PNPM_DOCKERFILE and PNPM_DOCKERFILE_ASTRO [Dockerfile.frontend, Dockerfile.frontend-astro]:
    PNPM_VERSION and the two PNPM_SHA256 build arguments follow mise.toml, mise.lock and the
    release. A refresh writes them. One that project.yaml names under `dockerfiles` must be there.

SOURCES and CONFIG_SOURCES are the one place that says where each tool's checksum comes from, and
so which hosts are contacted (for mise.lock: MISE_VENDOR_SUMS, MISE_SITE_SUMS and the GitHub
releases of the locked urls). Every row's url is checked before the first request. With --base REF
only rows that differ from REF are checked (a pull request), and all of mise.lock; without it every
row is. GITHUB_TOKEN (read-only) goes to api.github.com only. Every file it writes is written to a
temporary file in the same folder and renamed, so a stop leaves the old file. (uv writes a
regenerated lock itself, in place.)
Exit: 0 all pins match, 1 a difference or an error, 2 a bad command line, 127 uv is missing.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import astuple, dataclass, replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from pathlib import Path
from typing import IO, NoReturn

SELF = Path(__file__).resolve().parent.parent
ROOT = Path(os.environ.get("PROJECT_ROOT") or ".").resolve()
# Each pin source of a project: the setting that names it and where it is otherwise.
SETTINGS = {
    "PINS": "tools/pins.tsv",
    "SECURITY_CONFIG": "infra/security/config.yaml",
    "REQS": "tools/requirements",
    "CRD_SOURCES": "charts/app/ci/crds/sources.tsv",
    "MISE_TOML": "mise.toml",
    "MISE_LOCK": "mise.lock",
    "PNPM_DOCKERFILE": "Dockerfile.frontend",
    "PNPM_DOCKERFILE_ASTRO": "Dockerfile.frontend-astro",
}
HEX64 = re.compile(r"[0-9a-f]{64}")
# The documented regeneration command of a lock, plus --quiet.
# The pinned uv (installed by scripts/tools.sh) when present.
UV = str(SELF / ".tools" / "bin" / "uv") if (SELF / ".tools" / "bin" / "uv").is_file() else "uv"
UV_COMPILE = [
    *(UV, "pip", "compile", "--no-config", "--quiet", "--generate-hashes", "--no-header"),
    *("--python-version", "3.13", "--python-platform", "x86_64-unknown-linux-gnu"),
]
MIN_AGE = timedelta(
    days=7
)  # a release must be this old before it is pinned (Renovate minimumReleaseAge)
# Seconds between the tries of a transient failure, as in scripts/ci/kube_schemas.py.
FETCH_WAITS = (5, 20, 45, 60)
ATTEMPTS = len(FETCH_WAITS) + 1
TRANSIENT = {429, 500, 502, 503, 504}
PIN_FIELDS = 5  # name version platform url sha256
# A released version: numbers and dots. Nothing in it can leave the place a url has for it.
VERSION = re.compile(r"v?[0-9]+(\.[0-9]+)+")
MIN_SUM_FIELDS = 2  # a hash and a name
USAGE = "usage: pins-refresh.sh [--check] [--base REF] [name...]"

# tool -> (kind, checksum-file url template, the address of the pinned file).
# The address is the whole url, so a row whose url points elsewhere (a look-alike org, a pull
# request's ref, another version) is refused before anything is fetched. {ver} is the row's version,
# {file} one path segment. A uv: row's url is exactly the address.
# Fields of a checksum-file template: {url} the pin url, {dir} its directory, {ver} the version.
#   sumfile    a vendor file of "<sha256>  <asset>" lines (any of the usual path/star decorations)
#   hashfile   a file holding the bare sha256, beside the asset
#   yq-columns yq's `checksums` (one column per algorithm, ordered by checksums_hashes_order)
#   gh-digest  the release-asset `digest` from the GitHub releases API (no vendor file exists)
#   archive    a GitHub tag archive or a file at a tag (no vendor checksum): hashed on download
#   uv         a Python tool: hashed lock in tools/requirements/, checked against PyPI
#   none       uv downloads and verifies it itself
SOURCES: dict[str, tuple[str, str, str]] = {
    "mise": (
        "sumfile",
        "{dir}/SHASUMS256.txt",
        "https://github.com/jdx/mise/releases/download/v{ver}/{file}",
    ),
    "k8s-openapi": (
        "archive",
        "",
        "https://raw.githubusercontent.com/kubernetes/kubernetes/v{ver}/api/openapi-spec/swagger.json",
    ),
    "kyverno-chart": ("archive", "", "https://kyverno.github.io/kyverno/kyverno-{ver}.tgz"),
    "external-secrets-chart": (
        "archive",
        "",
        "https://github.com/external-secrets/external-secrets/releases/download/"
        "helm-chart-{ver}/external-secrets-{ver}.tgz",
    ),
    "cert-manager": (
        "archive",
        "",
        "https://github.com/cert-manager/cert-manager/releases/download/v{ver}/cert-manager.yaml",
    ),
    # Kubescape's framework files: the release publishes no checksum file; hashed on download.
    **{
        f"kubescape-{name}": (
            "archive",
            "",
            "https://github.com/kubescape/regolibrary/releases/download/{ver}/" + asset,
        )
        for name, asset in (
            ("nsa", "nsa"),
            ("mitre", "mitre"),
            ("inputs", "default_config_inputs"),
        )
    },
    # uv verifies this download itself; no checksum is recorded.
    "python": ("none", "", "uv:python"),
    "schemathesis": ("uv", "", "uv:schemathesis"),
    "yamale": ("uv", "", "uv:yamale"),
    "yamllint": ("uv", "", "uv:yamllint"),
    "pip-audit": ("uv", "", "uv:pip-audit"),
}

# config.yaml tool -> (github repo, checksum file, asset, algorithm).
# Mirrors tools-install.sh (linux, amd64).
# {v} is the version as pinned (with its "v"), {ver} without it.
CONFIG_SOURCES: dict[str, tuple[str, str, str, str]] = {
    "cosign": ("sigstore/cosign", "cosign_checksums.txt", "cosign-linux-amd64", "sha256"),
    "syft": ("anchore/syft", "syft_{ver}_checksums.txt", "syft_{ver}_linux_amd64.tar.gz", "sha256"),
    "grype": (
        "anchore/grype",
        "grype_{ver}_checksums.txt",
        "grype_{ver}_linux_amd64.tar.gz",
        "sha256",
    ),
    "grant": (
        "anchore/grant",
        "grant_{ver}_checksums.txt",
        "grant_{ver}_linux_amd64.tar.gz",
        "sha256",
    ),
    "osv-scanner": (
        "google/osv-scanner",
        "osv-scanner_SHA256SUMS",
        "osv-scanner_linux_amd64",
        "sha256",
    ),
    "sbomqs": (
        "interlynk-io/sbomqs",
        "checksums.txt",
        "sbomqs_{ver}_Linux_x86_64.tar.gz",
        "sha256",
    ),
    "sbom-utility": (
        "CycloneDX/sbom-utility",
        "sbom-utility-{v}-linux-amd64.tar.gz.md5",
        "sbom-utility-{v}-linux-amd64.tar.gz",
        "md5",
    ),
    "kubescape": (
        "kubescape/kubescape",
        "checksums.sha256",
        "kubescape_{ver}_linux_amd64",
        "sha256",
    ),
}


class PinError(Exception):
    """A pin could not be verified (fetch failed, asset not listed, malformed vendor file)."""


class MissingToolError(Exception):
    """A tool the run needs is not installed (exit 127)."""


def fail(message: str) -> NoReturn:
    raise PinError(message)


# The upstream CRDs kubeconform's schemas come from (scripts/ci/kube_schemas.py): a release asset or
# a file at a tag, so the sha256 is the file's own (hashed on download), like a tag archive. Each
# name is bound to its repository; {path} is a file's path in it.
_GH = "https://github.com/"
_RAW = "https://raw.githubusercontent.com/"
CRD_SOURCE_URLS = {
    "gateway-api": _GH + "kubernetes-sigs/gateway-api/releases/download/v{ver}/{file}",
    "gke-gateway-api": _RAW + "GoogleCloudPlatform/gke-gateway-api/v{ver}/{path}",
    "prometheus-engine": _RAW + "GoogleCloudPlatform/prometheus-engine/v{ver}/{path}",
    "external-secrets": _RAW + "external-secrets/external-secrets/v{ver}/{path}",
    "prometheus-operator": _GH
    + "prometheus-operator/prometheus-operator/releases/download/v{ver}/{file}",
}
CRD_FIELDS = 5  # name version url sha256 kinds


@dataclass(frozen=True)
class CrdSource:
    name: str
    version: str
    url: str
    sha256: str
    kinds: str


@dataclass(frozen=True)
class Pin:
    name: str
    version: str
    platform: str
    url: str
    sha256: str


def clean(text: str) -> str:
    """A project's or a vendor's text on one line: no control character starts a new one."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", "?", text)


def out(text: str) -> None:
    sys.stdout.write(clean(text) + "\n")


def complain(text: str) -> None:
    sys.stderr.write(clean(text) + "\n")


def source(setting: str) -> Path | None:
    """The file (REQS: folder) of a setting, or None when the project lacks its default."""
    value = os.environ.get(setting)
    path = ROOT / (value or SETTINGS[setting])
    wanted = path.is_dir() if setting == "REQS" else path.is_file()
    if wanted:
        # A link or a path in a pull request could make the run read a file of the machine.
        if path.resolve() != path or not path.is_relative_to(ROOT):
            shown = value or SETTINGS[setting]
            fail(f"{setting}: {shown} is a link, lies behind one or is outside the project")
        return path
    if value:
        fail(f"{setting} names a missing file: {value}")
    if path.exists() or path.is_symlink():
        fail(f"{SETTINGS[setting]} is not a regular {'folder' if setting == 'REQS' else 'file'}")
    return None


def write_atomic(path: Path, text: str) -> None:
    """Write `text` to a temporary file in the same folder, then rename it over `path`."""
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w") as stream:
            stream.write(text)
        if path.exists():
            shutil.copymode(path, name)
        else:
            Path(name).chmod(0o644)
        Path(name).replace(path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but never to anything but https."""

    def redirect_request(  # noqa: PLR0913, PLR0917
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not newurl.startswith("https://"):
            fail(f"non-https redirect to {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_request(url: str) -> urllib.request.Request:
    request = urllib.request.Request(url, headers={"User-Agent": "pins-refresh"})  # noqa: S310
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        # Unredirected: urllib would copy a normal header to wherever a redirect points.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    return request


def open_url(request: urllib.request.Request) -> bytes:
    opener = urllib.request.build_opener(HttpsOnlyRedirect)
    with opener.open(request, timeout=60) as resp:
        data: bytes = resp.read()
    return data


def fetch(url: str) -> bytes:
    """GET with bounded retries (timeouts, 429, 5xx); a 404 or any other answer is final."""
    if not url.startswith("https://"):
        fail(f"refusing non-https url {url}")
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return open_url(build_request(url))
        except urllib.error.HTTPError as exc:
            transient = exc.code in TRANSIENT
            error: Exception = exc
        except (TimeoutError, urllib.error.URLError, ConnectionError) as exc:
            transient, error = True, exc
        if not transient or attempt == ATTEMPTS:
            fail(f"cannot fetch {url}: {error}")
        time.sleep(FETCH_WAITS[attempt - 1])
    fail(f"cannot fetch {url}")  # unreachable; keeps the type checker honest


def utcnow() -> datetime:
    return datetime.now(UTC)


def exclude_newer(now: datetime) -> str:
    return (now - MIN_AGE).strftime("%Y-%m-%dT%H:%M:%SZ")


def base_known(base: str) -> bool:
    """True when git knows the ref (a commit)."""
    run = subprocess.run(  # noqa: S603
        ["git", "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True, check=False,
    )  # fmt: skip
    return run.returncode == 0


def git_show(base: str, rel: str) -> str:
    run = subprocess.run(  # noqa: S603
        ["git", "show", f"{base}:./{rel}"],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True, check=False,
    )  # fmt: skip
    return run.stdout if run.returncode == 0 else ""


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_pins(text: str, source: str = "pins") -> list[Pin]:
    pins = []
    for number, line in enumerate(text.splitlines(), 1):
        if line and not line.startswith("#"):
            fields = line.split("\t")
            if len(fields) != PIN_FIELDS:
                got = len(fields)
                fail(f"{source}:{number}: need {PIN_FIELDS} tab-separated fields, not {got}")
            pins.append(Pin(*fields))
    return pins


def parse_crd_sources(text: str, source: str = "sources") -> list[CrdSource]:
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if line and not line.startswith("#"):
            fields = line.split("\t")
            if len(fields) != CRD_FIELDS:
                got = len(fields)
                fail(f"{source}:{number}: need {CRD_FIELDS} tab-separated fields, not {got}")
            rows.append(CrdSource(*fields))
    return rows


def address_matches(template: str, url: str, version: str) -> bool:
    """Whether a plain https url is exactly the address of `version` (see SOURCES)."""
    if url_problem(url) is not None or not VERSION.fullmatch(version):
        return False
    fields = {
        "{ver}": re.escape(version),
        "{file}": "[A-Za-z0-9_.+-]+",
        "{path}": "[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*",
    }
    parts = re.split(r"(\{(?:ver|file|path)\})", template)
    return re.fullmatch("".join(fields.get(p, re.escape(p)) for p in parts), url) is not None


def crd_problem(row: CrdSource) -> str | None:
    template = CRD_SOURCE_URLS.get(row.name)
    if template is None:
        return "no vendor address for this name (CRD_SOURCE_URLS)"
    if not address_matches(template, row.url, row.version):
        return f"the url is not {template} for version {row.version}"
    return None


def crd_sha(row: CrdSource) -> str:
    """The sha256 of the file at the row's url; only the vendor's address is fetched."""
    why = crd_problem(row)
    if why:
        fail(why)
    return hashlib.sha256(fetch(row.url)).hexdigest()


def run_crd(row: CrdSource, text: str, *, check: bool) -> tuple[bool, str]:
    """Check or update one CRD source: (failed, the sources text with its sha256 updated)."""
    try:
        got = crd_sha(row)
    except (PinError, OSError, ValueError) as exc:
        out(f"ERROR crd {row.name} {row.version}: {exc}")
        return True, text
    if got == row.sha256:
        out(f"ok crd {row.name} {row.version}")
    elif check:
        out(f"DRIFT crd {row.name} {row.version}: recorded {row.sha256}, the file is {got}")
        return True, text
    else:
        text = text.replace("\t".join(astuple(row)), "\t".join(astuple(replace(row, sha256=got))))
        out(f"UPDATED crd {row.name} {row.version}")
    return False, text


def parse_config_tools(text: str) -> dict[str, str]:
    block = re.search(r"^tools:\n((?:[ #].*\n|\n)*)", text, re.MULTILINE)
    if not block:
        return {}
    return dict(re.findall(r"^  ([a-z][a-z0-9-]*): (v\S+)\s*$", block.group(1), re.MULTILINE))


# An environment marker (`; sys_platform == 'win32'`). It holds no `-`, so no option hides in one.
MARKER = r"""(?: ; [A-Za-z0-9_ .'"=!<>()]+)?"""


def parse_lock(text: str, pkg: str) -> tuple[str, set[str]]:
    """The version and hashes of `pkg` in a hash-pinned lock (the requirements are alphabetical)."""
    for match in re.finditer(
        r"^([A-Za-z0-9_.-]+)==([^\s;]+)"
        + MARKER
        + r" \\\n((?:[ \t]+--hash=sha256:[0-9a-f]{64}(?: \\)?\n?)+)",
        text,
        re.MULTILINE,
    ):
        if norm(match[1]) == norm(pkg):
            return match[2], set(HEX64.findall(match[3]))
    fail(f"lock has no hash-pinned {pkg}")


def sha_from_sumfile(text: str, asset: str) -> str:
    for line in text.splitlines():
        parts = line.split()
        if (
            len(parts) >= MIN_SUM_FIELDS
            and parts[-1].lstrip("*").rsplit("/", 1)[-1] == asset
            and HEX64.fullmatch(parts[0])
        ):
            return parts[0]
    fail(f"{asset} is not listed in the vendor checksum file")


def sha_from_yq(text: str, order: str, asset: str) -> str:
    if "SHA-256" not in order.split():
        fail("the vendor's checksums_hashes_order lists no SHA-256 column")
    column = order.split().index("SHA-256")
    for line in text.splitlines():
        parts = line.split()
        if parts and parts[0] == asset:
            if len(parts) > 1 + column and HEX64.fullmatch(parts[1 + column]):
                return parts[1 + column]
            break
    fail(f"no SHA-256 for {asset} in the vendor checksums")


def url_problem(url: str) -> str | None:
    """Why a vendor url is not a plain https url (a prefix match needs one), or None."""
    parts = urllib.parse.urlsplit(url)
    plain = (
        parts.scheme == "https"
        and parts.netloc == parts.hostname
        and not parts.query
        and not parts.fragment
        and not any(c in url for c in "%?#\\")
        and posixpath.normpath(parts.path) == parts.path
        and "//" not in parts.path
    )
    return None if plain else "not a plain https url (userinfo, port, query, fragment, %, .. or //)"


def check_prefix(pin: Pin) -> None:
    address = SOURCES[pin.name][2]
    if address.startswith("uv:"):
        ok = pin.url == address
    else:
        why = url_problem(pin.url)
        if why:
            fail(f"{pin.name}: url is {why}")
        ok = address_matches(address, pin.url, pin.version)
    if not ok:
        fail(f"{pin.name}: url is not the vendor's address {address} for version {pin.version}")


def vendor_sha(pin: Pin) -> str:
    kind, template, _prefix = SOURCES[pin.name]
    check_prefix(pin)
    directory, asset = pin.url.rsplit("/", 1)
    source = template.format(url=pin.url, dir=directory, ver=pin.version)
    if kind == "sumfile":
        return sha_from_sumfile(fetch(source).decode(), asset)
    if kind == "hashfile":
        value = (fetch(source).decode().split() or [""])[0]
        if not HEX64.fullmatch(value):
            fail(f"{source} does not hold a sha256")
        return value
    if kind == "yq-columns":
        return sha_from_yq(
            fetch(source).decode(), fetch(f"{directory}/checksums_hashes_order").decode(), asset
        )
    if kind == "gh-digest":
        match = re.fullmatch(
            r"https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)/(.+)", pin.url
        )
        if not match:
            fail(f"{pin.url} is not a GitHub release asset url")
        release = json.loads(
            fetch(f"https://api.github.com/repos/{match[1]}/releases/tags/{match[2]}")
        )
        for item in release.get("assets", []):
            digest = str(item.get("digest") or "")
            if item.get("name") == match[3] and re.fullmatch(f"sha256:{HEX64.pattern}", digest):
                return digest.removeprefix("sha256:")
        fail(f"the release lists no sha256 digest for {match[3]}")
    if kind == "archive":
        return hashlib.sha256(fetch(pin.url)).hexdigest()
    fail(f"{pin.name}: no checksum source of kind {kind}")


def lock_path(pin: Pin) -> Path:
    return ROOT / (os.environ.get("REQS") or SETTINGS["REQS"]) / f"{pin.name}.txt"


def problem(pin: Pin) -> str | None:
    """None when the pin matches its vendor, else what differs. PinError if that cannot be told."""
    check_prefix(pin)
    kind = SOURCES[pin.name][0]
    if kind == "none":
        return None
    if kind == "uv":
        # The PyPI hashes and release age of every lock entry are checked per lock (lock_problems).
        pkg = pin.url.removeprefix("uv:")
        lock_ver, _hashes = parse_lock(lock_path(pin).read_text(), pkg)
        if lock_ver != pin.version:
            return f"lock pins {pkg}=={lock_ver}, the pin version is {pin.version}"
        return None
    vendor = vendor_sha(pin)
    return None if vendor == pin.sha256 else f"recorded {pin.sha256}, vendor {vendor}"


# No "..", "/" or "?" in a name or a version: both become part of the PyPI address.
ENTRY_LINE = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9_.-]*)==((?:[A-Za-z0-9_+!-]|\.(?!\.))+)" + MARKER + r" \\"
)
HASH_LINE = re.compile(r"\s+--hash=sha256:([0-9a-f]{64})(?: \\)?")


def parse_lock_lines(text: str) -> tuple[dict[str, tuple[str, set[str]]], list[str]]:
    """Every `name==version` of a hash-pinned lock with its hashes, and the lines that fit no entry.

    uv writes one layout; anything else (an index option, a one-line requirement, `-r`, a URL) is
    reported, because `uv pip install -r` would honour it while the checks below would not see it.
    """
    entries: dict[str, tuple[str, set[str]]] = {}
    problems: list[str] = []
    current = ""
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entry, hashed = ENTRY_LINE.fullmatch(line), HASH_LINE.fullmatch(line)
        if entry:
            current = norm(entry[1])
            if current in entries:  # only one of them would be checked
                problems.append(f"line {number}: {current} is in the lock twice")
            entries[current] = (entry[2], set())
        elif hashed and current:
            entries[current][1].add(hashed[1])
        else:
            kind = "option" if stripped.startswith("-") and not hashed else "unparsed"
            problems.append(f"line {number}: {kind} line")
    problems += [f"{n} {v}: no hashes" for n, (v, h) in entries.items() if not h]
    if not entries:
        problems.append("no hash-pinned entries")
    return entries, problems


def lock_entries(text: str) -> dict[str, tuple[str, set[str]]]:
    return parse_lock_lines(text)[0]


def lock_syntax_problems(text: str) -> list[str]:
    return parse_lock_lines(text)[1]


def lock_problems(path: Path) -> list[str]:
    """Recorded hashes must be on PyPI for that version, and those files 7+ days old."""
    text = path.read_text()
    found = lock_syntax_problems(text)
    cutoff = utcnow() - MIN_AGE
    for name, (version, hashes) in sorted(lock_entries(text).items()):
        files = json.loads(fetch(f"https://pypi.org/pypi/{name}/{version}/json"))["urls"]
        published = {f["digests"]["sha256"] for f in files}
        if hashes - published:
            found.append(
                f"{name} {version}: {len(hashes - published)} hash(es) PyPI does not publish"
            )
        recorded = [f for f in files if f["digests"]["sha256"] in hashes]
        young = [f for f in recorded if datetime.fromisoformat(f["upload_time_iso_8601"]) > cutoff]
        if young:
            found.append(f"{name} {version}: uploaded less than 7 days ago")
    return found


def config_problem(name: str, version: str) -> str | None:
    repo, sums, asset, algo = CONFIG_SOURCES[name]
    fields = {"v": version, "ver": version.removeprefix("v")}
    base = f"https://github.com/{repo}/releases/download/{version}"
    text = fetch(f"{base}/{sums.format(**fields)}").decode()
    if algo == "md5":
        return (
            None
            if re.fullmatch(r"[0-9a-f]{32}", text.strip())
            else "vendor md5 file does not hold a digest"
        )
    sha_from_sumfile(text, asset.format(**fields))
    return None


def compile_command(lock: Path, constraints: Path, now: datetime) -> list[str]:
    """Regenerate in place (the old lock is the preference: no upgrades), with a cutoff."""
    return [
        *UV_COMPILE,
        "--exclude-newer",
        exclude_newer(now),
        "-c",
        str(constraints),
        "-o",
        lock.name,  # relative: run from the lock's directory, so no absolute path reaches the file
        "-",
    ]


def tidy_annotations(text: str) -> str:
    """Remove uv's `-c`/`-r <absolute path>` sources from the `# via` lines.

    Those paths belong to the machine that ran uv (a temp file, a scratch dir): they must never be
    committed, and dropping them keeps a regenerated lock identical to the committed one.
    """
    text = re.sub(r"^ +# via -[cr] /\S*\n", "", text, flags=re.MULTILINE)
    text = re.sub(r"^ +#   -[cr] /\S*\n", "", text, flags=re.MULTILINE)
    text = re.sub(r"^ +# via\n(?! +#   )", "", text, flags=re.MULTILINE)
    return re.sub(
        r"^( +)# via\n +#   (\S[^\n]*)\n(?! +#   )", r"\1# via \2\n", text, flags=re.MULTILINE
    )


def regenerate_lock(pin: Pin) -> None:
    """Rewrite the pin's lock; pyyaml stays at the version of pyyaml.txt."""
    lock = lock_path(pin)
    constraints = ""
    pyyaml = lock.parent / "pyyaml.txt"
    if pyyaml.is_file():
        constraints = f"pyyaml=={parse_lock(pyyaml.read_text(), 'pyyaml')[0]}\n"
    with tempfile.TemporaryDirectory() as tmp:
        constraint_file = Path(tmp) / "constraints.txt"
        constraint_file.write_text(constraints)
        try:
            result = subprocess.run(  # noqa: S603
                compile_command(lock, constraint_file, utcnow()),
                input=f"{pin.url.removeprefix('uv:')}=={pin.version}\n", text=True, check=False,
                cwd=lock.parent,
            )  # fmt: skip
        except FileNotFoundError as exc:
            msg = "uv"
            raise MissingToolError(msg) from exc
    if result.returncode:
        fail(f"uv pip compile failed for {pin.name}")
    tidy = tidy_annotations(lock.read_text())
    if re.search(r"^\s*#.*\s-[rc]\s+/", tidy, re.MULTILINE):
        fail(f"{pin.name}: the regenerated lock still names an absolute path")
    write_atomic(lock, tidy)


# When the checker itself changes, every row is checked: a row diff would hide a broken checker.
WATCHED = (
    "scripts/pins_refresh.py",
    "scripts/pins-refresh.sh",
    ".github/workflows/pins.yml",
)


def changed(
    base: str,
    selection: tuple[list[Pin], dict[str, str], list[Path]],
    rels: tuple[str, str],
) -> tuple[list[Pin], dict[str, str], list[Path]]:
    """Rows, config tools and locks that differ from `base` (all of them if the checker changed)."""
    pins, tools, locks = selection
    for rel in WATCHED:
        current = (ROOT / rel).read_text() if (ROOT / rel).is_file() else ""
        if git_show(base, rel) != current:
            return selection
    old_pins = {(p.name, p.platform): p for p in parse_pins(git_show(base, rels[0]))}
    old_tools = parse_config_tools(git_show(base, rels[1]))

    def lock_differs(path: Path) -> bool:
        return git_show(base, os.path.relpath(path, ROOT)) != path.read_text()

    picked = [
        p
        for p in pins
        if old_pins.get((p.name, p.platform)) != p
        or (SOURCES[p.name][0] == "uv" and lock_differs(lock_path(p)))
    ]
    return (
        picked,
        {n: v for n, v in tools.items() if old_tools.get(n) != v},
        [path for path in locks if lock_differs(path)],
    )


def parse_args(argv: list[str]) -> tuple[bool, str, list[str]]:
    """(check, base, names); ValueError carries the message for a bad command line."""
    check, base, names = False, "", []
    args = iter(argv)
    for arg in args:
        if arg == "--check":
            check = True
        elif arg == "--base":
            base = next(args, "")
            if not base:
                msg = "--base needs a value"
                raise ValueError(msg)
        elif arg.startswith("-"):
            msg = f"unknown option {arg}"
            raise ValueError(msg)
        else:
            names.append(arg)
    if base and not check:
        msg = "--base only applies with --check"
        raise ValueError(msg)
    return check, base, names


def run_pin(pin: Pin, text: str, *, check: bool) -> tuple[bool, str]:
    """Check or update one pin: (failed, the pins file text with this pin's checksum updated)."""
    try:
        found = problem(pin)
        if not found:
            out(f"ok {pin.name} {pin.version}")
        elif check:
            out(f"DRIFT {pin.name} {pin.version}: {found}")
            return True, text
        else:
            if SOURCES[pin.name][0] == "uv":
                regenerate_lock(pin)
            else:
                new = replace(pin, sha256=vendor_sha(pin))
                text = text.replace("\t".join(astuple(pin)), "\t".join(astuple(new)))
            out(f"UPDATED {pin.name} {pin.version}: {found}")
    except (PinError, OSError, KeyError, ValueError) as exc:
        out(f"ERROR {pin.name} {pin.version}: {exc}")
        return True, text
    return False, text


def run_tool(name: str, version: str) -> bool:
    try:
        found = config_problem(name, version)
    except (PinError, ValueError) as exc:
        out(f"ERROR {name} {version} (config.yaml): {exc}")
        return True
    out(f"DRIFT {name} {version}: {found}" if found else f"ok {name} {version} (config.yaml)")
    return bool(found)


def run_pip(name: str, version: str, reqs: Path | None) -> bool:
    """The lock of a `tools_pip` tool pins the configured version. True on a problem."""
    lock = reqs / f"{name}.txt" if reqs else None
    if lock is None or not lock.is_file():
        out(f"not checked: {name} {version} has no lock (config.yaml)")
        return False
    try:
        locked, _hashes = parse_lock(lock.read_text(), name)
    except PinError as exc:
        out(f"ERROR {name} {version}: {exc}")
        return True
    if locked != version:
        out(f"DRIFT {name}: the lock pins {locked}, config.yaml says {version}")
        return True
    out(f"ok {name} {version} (its lock)")
    return False


def run_lock(path: Path) -> bool:
    try:
        found = lock_problems(path)
    except (PinError, OSError, KeyError, ValueError) as exc:
        out(f"ERROR lock {path.stem}: {exc}")
        return True
    for line in found:
        out(f"DRIFT lock {path.stem}: {line}")
    if not found:
        out(f"ok lock {path.stem}")
    return bool(found)


# Every key that mise.lock may hold. Another one could be read by mise and by no check here.
LOCK_SECTIONS = {"lockfile_version", "tools"}
ENTRY_KEYS = {"version", "backend", "specifiers", "options"}
PLATFORM_KEYS = {"checksum", "url", "url_api", "provenance", "size"}
# The platform of CI: its download is always checked.
CI_PLATFORM = "linux-x64"


def platform_tables(entry: dict) -> dict[str, dict]:
    """Every platform of a lock entry, whatever mise.toml lists."""
    prefix = "platforms."
    return {k.removeprefix(prefix): v for k, v in entry.items() if k.startswith(prefix)}


def entry_problems(name: str, entry: dict, options: dict, platforms: list[str]) -> list[str]:
    found = [
        f"{name}: unknown key {key} in mise.lock"
        for key in entry
        if key not in ENTRY_KEYS and not key.startswith("platforms.")
    ]
    # mise passes over an entry whose options are not those of mise.toml.
    if "options" in entry and entry["options"] != options:
        found.append(f"{name}: mise.lock has options that mise.toml does not set")
    tables = platform_tables(entry)
    for platform in dict.fromkeys([*platforms, *tables]):
        table = tables.get(platform, {})
        found += [
            f"{name}: unknown key {key} for {platform} in mise.lock"
            for key in table
            if key not in PLATFORM_KEYS
        ]
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(table.get("checksum", ""))):
            found.append(f"{name}: no sha256 for {platform} in mise.lock")
    return found


# What mise.toml may hold. Any other key fails: a setting can send every download to another server
# (url_replacements), [env] can run a file, and an option can name another API.
CONFIG_SECTIONS = {"env", "min_version", "settings", "tool_alias", "tools"}
CONFIG_SETTINGS = {
    "aqua.cosign",
    "aqua.github_attestations",
    "aqua.minisign",
    "aqua.slsa",
    "disable_backends",
    "github_attestations",
    "lockfile",
    "lockfile_platforms",
    "locked",
    "minimum_release_age",
    "slsa",
    "use_versions_host",
    "use_versions_host_track",
}
CONFIG_OPTIONS = {"version", "platforms.*.rename_exe", "rename_exe"}


def flat(table: dict, prefix: str = "") -> list[str]:
    """The dotted name of every value in a table; an empty table is a name too."""
    names = []
    for key, value in table.items():
        nested = isinstance(value, dict) and value
        names += flat(value, f"{prefix}{key}.") if nested else [f"{prefix}{key}"]
    return names


def mise_config_problems(cfg: dict) -> list[str]:
    """Every key of mise.toml that this check does not know."""
    found = [f"unknown section {key}" for key in cfg if key not in CONFIG_SECTIONS]
    found += [
        f"unknown setting {name}"
        for name in flat(cfg.get("settings", {}))
        if name not in CONFIG_SETTINGS
    ]
    found += [
        f"unknown [env] entry {name}" for name in flat(cfg.get("env", {})) if name != "_.path"
    ]
    for tool, value in cfg.get("tools", {}).items():
        for name in flat(value) if isinstance(value, dict) else []:
            if re.sub(r"^platforms\.[^.]+\.", "platforms.*.", name) not in CONFIG_OPTIONS:
                found.append(f"{tool}: unknown option {name}")
    return [f"mise.toml: {ascii(problem)[1:-1]}" for problem in found]


def mise_problems(config: str, lock: str) -> list[str]:
    """Where mise.lock does not follow mise.toml: a tool at another version, with more than one
    entry, without a sha256 for a platform, missing, or no longer configured."""
    cfg = tomllib.loads(config)
    platforms = cfg["settings"]["lockfile_platforms"]
    found = mise_config_problems(cfg)
    if CI_PLATFORM not in platforms:
        found.append(f"mise.toml: {CI_PLATFORM} is not in lockfile_platforms")
    # A value is a version, or a table of options with the version in it.
    wanted: dict[str, tuple[str, object, dict]] = {}
    for key, value in cfg.get("tools", {}).items():
        short = key.removeprefix("core:")
        if short in wanted:
            found.append(f"{key}: in mise.toml twice")
        table = value if isinstance(value, dict) else {"version": value}
        options = {k: v for k, v in table.items() if k != "version"}
        wanted[short] = (key, table.get("version"), options)
    document = tomllib.loads(lock)
    found += [f"mise.lock: unknown section {key}" for key in document if key not in LOCK_SECTIONS]
    locked = document.get("tools", {})
    for short, (key, version, options) in wanted.items():
        entries = locked.get(short) or []
        if not entries:
            found.append(f"{key}: not in mise.lock")
            continue
        if len(entries) > 1:
            found.append(f"{key}: {len(entries)} entries in mise.lock, want one")
        for entry in entries:
            if entry.get("version") != version:
                got = entry.get("version")
                found.append(f"{key}: mise.toml pins {version}, mise.lock has {got}")
            found += entry_problems(key, entry, options, platforms)
    found += [f"{short}: in mise.lock, not in mise.toml" for short in locked if short not in wanted]
    return found + mise_url_problems(config, lock)


# Where each mise.lock entry may download from: its key (resolved through mise.toml's
# [tool_alias]) -> (url, url_api, or None where the lock must hold no url_api). {v} is the locked
# version, {tag} a release tag ending in it, {file} one path segment, {id} a number, {repo} the
# key's <owner>/<repo>. An aqua: or github: <owner>/<repo> key with no row here downloads from that
# repository's releases (GITHUB_ORIGIN); any other key has no rule and is a problem, so a new tool
# is anchored before it is locked.
MISE_ORIGINS: dict[str, tuple[str, str | None]] = {
    "core:node": ("https://nodejs.org/dist/v{v}/{file}", None),
    "aqua:helm/helm": ("https://get.helm.sh/helm-v{v}-{file}", None),
    "aqua:kubernetes/kubernetes/kubectl": (
        "https://dl.k8s.io/v{v}/bin/{file}/{file}/kubectl",
        None,
    ),
    # Its recipe downloads the tag archive.
    "aqua:bats-core/bats-core": (
        "https://github.com/{repo}/archive/refs/tags/v{v}.tar.gz",
        "https://api.github.com/repos/{repo}/tarball/v{v}",
    ),
}
GITHUB_ORIGIN = (
    "https://github.com/{repo}/releases/download/{tag}/{file}",
    "https://api.github.com/repos/{repo}/releases/assets/{id}",
)
GITHUB_KEY = re.compile(r"(?:aqua|github):([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")
ORIGIN_FIELD = re.compile(r"(\{(?:v|tag|file|id|repo)\})")


def origin_matches(template: str, url: str, repo: str, version: str) -> bool:
    """Whether a plain https url fits a MISE_ORIGINS template (its literal parts match exactly)."""
    fields = {
        "{v}": re.escape(version),
        "{tag}": f"[A-Za-z0-9_.+-]*{re.escape(version)}",
        "{file}": "[A-Za-z0-9_.+-]+",
        "{id}": "[0-9]+",
        "{repo}": re.escape(repo),
    }
    pattern = "".join(fields.get(p, re.escape(p)) for p in ORIGIN_FIELD.split(template))
    return url_problem(url) is None and re.fullmatch(pattern, url) is not None


def mise_url_problems(config: str, lock: str) -> list[str]:
    """Where a mise.lock url or url_api is not under the origin its key implies (offline). The
    sha256 alone proves nothing when a pull request swaps both the url and the checksum."""
    cfg = tomllib.loads(config)
    aliases, tools = cfg.get("tool_alias", {}), cfg.get("tools", {})
    found: list[str] = []
    for short, entries in tomllib.loads(lock).get("tools", {}).items():
        core = f"core:{short}"  # mise.toml may name a core tool with or without the prefix
        key = aliases.get(short) or (core if core in tools or core in MISE_ORIGINS else short)
        for entry in entries:
            found += entry_url_problems(short, key, entry)
    return found


def entry_url_problems(short: str, key: str, entry: dict) -> list[str]:
    if entry.get("backend") != key:
        return [f"{short}: backend {entry.get('backend')}, mise.toml says {key}"]
    repo = GITHUB_KEY.fullmatch(key)
    rule = MISE_ORIGINS.get(key) or (GITHUB_ORIGIN if repo else None)
    if rule is None:
        return [f"{short}: no origin rule for {key}"]
    owner_repo, version = (repo[1] if repo else ""), str(entry.get("version"))
    found = []
    for platform, locked in platform_tables(entry).items():
        for field, template in (("url", rule[0]), ("url_api", rule[1])):
            url = locked.get(field)
            if url is None and (field == "url_api" or not locked):
                continue  # no url_api is fine; a missing platform is mise_problems' finding
            if template is None or not origin_matches(template, url or "", owner_repo, version):
                where = template.replace("{repo}", owner_repo) if template else "nowhere"
                found.append(f"{short}: {platform} {field} {url} is not under {where}")
    return found


# github: tool in mise.lock -> the vendor's checksum file beside the asset ({dir} is its directory),
# or "" where the vendor publishes none (the lock then holds GitHub's release-asset digest).
MISE_VENDOR_SUMS = {
    "github:helm-unittest/helm-unittest": "{dir}/helm-unittest-checksum.sha",
    "github:oasdiff/oasdiff": "{dir}/checksums.txt",
    "github:prometheus/prometheus": "{dir}/sha256sums.txt",
    "github:sbdchd/squawk": "",
}
# Vendor site -> its checksum file for a download ({dir} is the download's directory).
MISE_SITE_SUMS = {
    "get.helm.sh": "{url}.sha256sum",
    "dl.k8s.io": "{url}.sha256",  # the bare sha256
    "nodejs.org": "{dir}/SHASUMS256.txt",
}
RELEASE_ASSET = re.compile(r"https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)/([^/]+)")
TAG_ARCHIVE = re.compile(r"https://github\.com/[^/]+/[^/]+/archive/refs/tags/[^/]+")


def locked_vendor_sha(url: str, sums: str, get: Callable[[str], bytes]) -> str:
    """The vendor's sha256 of a locked download, chosen by its url; "" where the release lists no
    digest. `sums` names a checksum file beside a release asset. PinError when there is none."""
    directory, asset = url.rsplit("/", 1)
    if sums:
        return sha_from_sumfile(get(sums.format(dir=directory)).decode(), asset)
    release = RELEASE_ASSET.fullmatch(url)
    if release:
        repo, tag, name = release.groups()
        api = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
        digests = {a.get("name"): a.get("digest") for a in json.loads(get(api)).get("assets", [])}
        name = urllib.parse.unquote(name)
        if name not in digests:
            fail(f"the release does not list {name}")
        return str(digests[name] or "").removeprefix("sha256:")
    if TAG_ARCHIVE.fullmatch(url):  # no vendor checksum: hashed on download
        return hashlib.sha256(get(url)).hexdigest()
    site = urllib.parse.urlsplit(url).netloc
    template = MISE_SITE_SUMS.get(site)
    if template is None:
        fail(f"no vendor checksum source for {url}")
    source = template.format(url=url, dir=directory)
    text = get(source).decode()
    if site != "dl.k8s.io":
        return sha_from_sumfile(text, asset)
    value = (text.split() or [""])[0]
    if not HEX64.fullmatch(value):
        fail(f"{source} does not hold a sha256")
    return value


def mise_vendor_problems(config: str, lock: str) -> list[str]:
    """Where a locked checksum, of any tool and platform, is not the vendor's published one
    (network). A github: tool with no entry in MISE_VENDOR_SUMS is a problem too."""
    cfg = tomllib.loads(config)
    aliases = cfg.get("tool_alias", {})
    locked = tomllib.loads(lock).get("tools", {})
    found: list[str] = []
    fetched: dict[str, bytes] = {}

    def get(url: str) -> bytes:
        if url not in fetched:
            fetched[url] = fetch(url)
        return fetched[url]

    for name in {**cfg.get("tools", {}), **locked}:
        key = str(aliases.get(name, name))
        sums, prefix = "", "https://"
        if key.startswith("github:"):
            if key not in MISE_VENDOR_SUMS:
                found.append(f"{key}: no vendor checksum source in MISE_VENDOR_SUMS")
                continue
            sums = MISE_VENDOR_SUMS[key]
            prefix = f"https://github.com/{key.removeprefix('github:')}/releases/download/"
        for entry in locked.get(name) or []:
            for platform, table in platform_tables(entry).items():
                url, sha = table.get("url", ""), table.get("checksum", "").removeprefix("sha256:")
                if not sha:
                    continue  # a missing checksum is mise_problems' finding
                # A tag or an asset name may be percent-encoded; what it decodes to must be plain.
                if not url.startswith(prefix) or url_problem(urllib.parse.unquote(url)):
                    found.append(f"{key}: {platform} url is not a plain url under {prefix}")
                    continue
                try:
                    vendor = locked_vendor_sha(url, sums, get)
                except PinError as exc:
                    found.append(f"{key}: {platform} {exc}")
                    continue
                if not vendor:
                    out(f"not compared: {key} {platform} (the release lists no digest)")
                elif vendor != sha:
                    found.append(f"{key}: {platform} lock has {sha}, vendor {vendor}")
    return found


def mise_lock(platforms: list[str]) -> bool:
    """Run `mise lock` through the project's tools.sh, which drops every token. A refresh only."""
    tools_sh = ROOT / "scripts/tools.sh"
    if not tools_sh.is_file():
        return False
    cmd = [str(tools_sh), "mise", "lock", "--platform", ",".join(platforms)]
    return subprocess.run(cmd, check=False).returncode == 0  # noqa: S603


def run_mise(toml: Path | None, lock: Path | None, *, check: bool) -> bool:
    """Check mise.lock against mise.toml; refreshing runs `mise lock` first. True on a problem."""
    if toml is None and lock is None:
        return False
    if toml is None or lock is None:
        out(f"ERROR mise: {'mise.toml' if toml is None else 'mise.lock'} is missing")
        return True
    try:
        config = toml.read_text()
        found = mise_problems(config, lock.read_text())
        if found and check:
            for line in found:
                out(f"DRIFT mise.lock: {line}")
            return True
        if found:
            platforms = tomllib.loads(config)["settings"]["lockfile_platforms"]
            out(f"UPDATED mise.lock: {len(found)} difference(s), running mise lock")
            if not mise_lock(platforms):
                out("ERROR mise.lock: `scripts/tools.sh mise lock` failed")
                return True
            found = mise_problems(config, lock.read_text())
        # in step with the config: now the vendors' own checksum files
        found += mise_vendor_problems(config, lock.read_text())
    except (PinError, ValueError, KeyError) as exc:
        out(f"ERROR mise.lock: {exc}")
        return True
    for line in found:
        out(f"DRIFT mise.lock: {line}")
    if not found:
        out("ok mise.lock")
    return bool(found)


PNPM_KEY = "aqua:pnpm/pnpm"


def pnpm_image_problems(
    dockerfile: str, config: str, lock: str
) -> tuple[list[str], list[str], str]:
    """(vendor problems, Dockerfile drift, the fixed Dockerfile) for the image's pnpm.
    Network: the pnpm release's asset digests."""
    version = str(tomllib.loads(config)["tools"][PNPM_KEY])
    entry = tomllib.loads(lock)["tools"][PNPM_KEY][0]
    amd64 = str(entry["platforms.linux-x64"]["checksum"]).removeprefix("sha256:")
    release = json.loads(fetch(f"https://api.github.com/repos/pnpm/pnpm/releases/tags/v{version}"))
    digests = {
        str(a.get("name")): str(a.get("digest") or "").removeprefix("sha256:")
        for a in release.get("assets", [])
    }
    vendor: list[str] = []
    if digests.get("pnpm-linux-x64.tar.gz") != amd64:
        vendor.append(f"mise.lock's linux-x64 sha256 {amd64} is not the release's digest")
    arm64 = digests.get("pnpm-linux-arm64.tar.gz", "")
    if not HEX64.fullmatch(arm64):
        vendor.append(f"the v{version} release lists no sha256 digest for pnpm-linux-arm64.tar.gz")
    want = {"PNPM_VERSION": version, "PNPM_SHA256_AMD64": amd64, "PNPM_SHA256_ARM64": arm64}
    drift: list[str] = []
    for name, value in want.items():
        line = re.compile(rf"^ARG {name}=(\S*)$", re.MULTILINE)
        given = line.findall(dockerfile)
        if not given:
            drift.append(f"no ARG {name}")
        drift += [f"{name} is {old}, want {value}" for old in given if old != value]
        dockerfile = line.sub(f"ARG {name}={value}", dockerfile)
        # A value set any other way (ENV, a second name on a line) would win over the checked ARG.
        sets = re.compile(rf"(?<![\w{{$]){name}(=|[ \t]+[^ \t])")
        drift += [
            f"line {number}: {name} is set outside a plain ARG line"
            for number, text in enumerate(dockerfile.splitlines(), 1)
            if not text.lstrip().startswith("#")
            and sets.search(text)
            and not re.fullmatch(rf"ARG {name}=\S*", text)
        ]
    return vendor, drift, dockerfile


def run_pnpm(dockerfile: Path, toml: Path | None, lock: Path | None, *, check: bool) -> bool:
    """One Dockerfile's pnpm ARGs against mise.toml, mise.lock and the release. True on a fault."""
    name = dockerfile.name
    if toml is None or lock is None:
        out(f"ERROR {name} pnpm: needs mise.toml and mise.lock")
        return True
    text = dockerfile.read_text()
    try:
        vendor, drift, new = pnpm_image_problems(text, toml.read_text(), lock.read_text())
    except (PinError, ValueError, KeyError) as exc:
        out(f"ERROR {name} pnpm: {exc}")
        return True
    if drift and not check and not vendor and new != text:
        write_atomic(dockerfile, new)
        out(f"UPDATED {name} pnpm: {'; '.join(drift)}")
        drift = [d for d in drift if d.startswith(("no ARG", "line "))]
    for line in vendor + drift:
        out(f"DRIFT {name} pnpm: {line}")
    if not vendor and not drift:
        out(f"ok {name} pnpm")
    return bool(vendor or drift)


def run_crds(path: Path, rows: list[CrdSource], base: str, *, check: bool) -> bool:
    """Check or update these CRD sources. Rows that are unchanged since `base` are skipped, unless
    the checker itself changed. True on a problem."""
    text = path.read_text()
    if base and all(
        git_show(base, rel) == ((ROOT / rel).read_text() if (ROOT / rel).is_file() else "")
        for rel in WATCHED
    ):
        old = set(parse_crd_sources(git_show(base, os.path.relpath(path, ROOT))))
        rows = [c for c in rows if c not in old]
    failed, new = False, text
    for row in rows:
        bad, new = run_crd(row, new, check=check)
        failed = failed or bad
    if new != text:
        write_atomic(path, new)
    return failed


def main(argv: list[str]) -> int:
    try:
        check, base, names = parse_args(argv)
    except ValueError as exc:
        complain(f"pins-refresh: {exc}")
        complain(USAGE)
        return 2
    try:
        return run(check=check, base=base, names=names)
    except MissingToolError as exc:
        complain(f"pins-refresh: missing tool: {exc}; run make tools")
        return 127
    except PinError as exc:  # a malformed row: the file, the row and the reason
        complain(f"pins-refresh: {exc}")
        return 1
    except FileNotFoundError as exc:
        complain(f"pins-refresh: cannot read {exc.filename}: {exc.strerror}")
        return 1


def pip_tools(text: str) -> dict[str, str]:
    """The `tools_pip:` block of the security configuration."""
    block = re.search(r"^tools_pip:\n((?:[ #].*\n|\n)*)", text, re.MULTILINE)
    if not block:
        return {}
    return dict(re.findall(r"^  ([a-z][a-z0-9-]*): ([0-9]\S*)\s*$", block.group(1), re.MULTILINE))


def config_unread(text: str) -> list[str]:
    """The entries of `tools:` and `tools_pip:` that the readers above would pass over."""
    found = []
    # Read here by lines, by the install scripts as YAML. Both must see the same blocks:
    # plain keys at the left margin, each block once, each name once.
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if lines and lines[0] == "---":
        lines = lines[1:]
    plain = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*:(\s.*)?|-(\s.*)?")
    top = [ln for ln in lines if not ln.startswith(" ")]
    if (lines and lines[0].startswith(" ")) or not all(plain.fullmatch(ln) for ln in top):
        found.append("the top level: not only plain keys at the left margin")
    for key in ("tools", "tools_pip"):
        if sum(ln.startswith(f"{key}:") for ln in top) > 1:
            found.append(f"{key}: the block is there twice")
    for key, read in (("tools", parse_config_tools(text)), ("tools_pip", pip_tools(text))):
        block = re.search(rf"^{key}:[ \t]*(.*)\n((?:[ #].*\n|\n)*)", f"{text}\n", re.MULTILINE)
        if not block:
            continue
        lines = [block[1], *block[2].splitlines()]
        names = [ln.split(":")[0].strip() for ln in lines if ln.strip()[:1] not in ("", "#")]
        found += [f"{key}: {name}" for name in names if name not in read]
        found += [f"{key}: {name} twice" for name in read if names.count(name) > 1]
    return found


def refused(pins: list[Pin], tools: dict[str, str], crds: list[CrdSource]) -> list[str]:
    """Why nothing may be fetched: a row with no source, or a url that is not its vendor's."""
    found = []
    seen: set[tuple[str, str]] = set()
    for pin in pins:
        if (pin.name, pin.platform) in seen:  # tools.sh reads the first of them
            found.append(f"ERROR {pin.name}: {pin.platform} is there twice")
        seen.add((pin.name, pin.platform))
        if pin.name not in SOURCES:
            found.append(f"ERROR {pin.name}: no checksum source")
            continue
        try:
            check_prefix(pin)
        except PinError as exc:
            found.append(f"ERROR {pin.name} {pin.version}: {exc}")
    for name, version in tools.items():
        if name not in CONFIG_SOURCES:
            found.append(f"ERROR {name}: no checksum source")
        elif not re.fullmatch(r"v[0-9]+(\.[0-9]+)*", version):
            found.append(f"ERROR {name} (config.yaml): not a version of the form vN.N.N")
    for row in crds:
        why = crd_problem(row)
        if why:
            found.append(f"ERROR crd {row.name}: {why}")
    return found


def declared_dockerfiles() -> set[str]:
    """The names in the `dockerfiles:` list of the project's project.yaml."""
    path = ROOT / "project.yaml"
    if not path.is_file():
        return set()
    text = re.sub(r"#.*", "", path.read_text())
    block = re.search(r"^dockerfiles:(.*(?:\n(?:[ \t-].*)?)*)", text, re.MULTILINE)
    return set(re.findall(r"[A-Za-z0-9_./-]+", block[1])) if block else set()


def config_annotations(text: str) -> list[str]:
    """The scanner pins whose Renovate annotation names another repository than the one checked."""
    found = re.findall(r"depName=(\S+)[ \t]*\n[ \t]+([a-z][a-z0-9-]*): v", text)
    return [
        f"{name}: the annotation names {repo}, the checksums are those of {CONFIG_SOURCES[name][0]}"
        for repo, name in found
        if name in CONFIG_SOURCES and repo != CONFIG_SOURCES[name][0]
    ]


def run(*, check: bool, base: str, names: list[str]) -> int:
    paths = {setting: source(setting) for setting in SETTINGS}
    for setting, path in paths.items():
        if path is None:
            out(f"not checked: {SETTINGS[setting]} is not there ({setting})")
    declared = declared_dockerfiles()
    for setting in ("PNPM_DOCKERFILE", "PNPM_DOCKERFILE_ASTRO"):
        if paths[setting] is None and SETTINGS[setting] in declared:
            fail(f"project.yaml names {SETTINGS[setting]}, which is not there")
    pins_path, config_path = paths["PINS"], paths["SECURITY_CONFIG"]
    crd_path, reqs = paths["CRD_SOURCES"], paths["REQS"]
    toml, mise_lockfile = paths["MISE_TOML"], paths["MISE_LOCK"]
    dockerfiles = [p for p in (paths["PNPM_DOCKERFILE"], paths["PNPM_DOCKERFILE_ASTRO"]) if p]

    text = pins_path.read_text() if pins_path else ""
    config = config_path.read_text() if config_path else ""
    pins = parse_pins(text, pins_path.name if pins_path else "pins")
    tools, pips = parse_config_tools(config), pip_tools(config)
    crds = parse_crd_sources(crd_path.read_text(), crd_path.name) if crd_path else []
    locks = sorted(reqs.glob("*.txt")) if reqs else []
    for path in locks:
        if path.resolve().parent != reqs.resolve() or path.is_symlink():
            fail(f"the lock {path.name} is a link")
    mise_tools = tomllib.loads(toml.read_text()).get("tools", {}) if toml else {}

    bad = refused(pins, tools, crds)
    bad += [
        f"ERROR config.yaml {entry}: not a version that is read" for entry in config_unread(config)
    ]
    bad += [f"ERROR config.yaml {entry}" for entry in config_annotations(config)]
    for line in bad:
        out(line)
    if bad:
        return 1
    if not (pins or tools or pips or crds or locks or mise_tools or mise_lockfile or dockerfiles):
        out("ERROR no pin found: nothing was checked")
        return 1
    if names:
        pins = [p for p in pins if p.name in names]
        tools = {n: v for n, v in tools.items() if n in names}
        pips = {n: v for n, v in pips.items() if n in names}
        locks = [path for path in locks if path.stem in names]
        crds = [c for c in crds if c.name in names]
        unknown = set(names) - {p.name for p in pins} - set(tools) - set(pips)
        unknown -= {path.stem for path in locks} | {c.name for c in crds}
        if unknown:
            out(f"ERROR no pin named {', '.join(sorted(unknown))}")
            return 1
    if base and not base_known(base):
        out(f"base {base} is not known to git: every row is checked")
    if base:
        rels = tuple(
            os.path.relpath(path or ROOT / SETTINGS[setting], ROOT)
            for setting, path in (("PINS", pins_path), ("SECURITY_CONFIG", config_path))
        )
        pins, tools, locks = changed(base, (pins, tools, locks), rels)
    failed = bool(crd_path) and run_crds(crd_path, crds, base, check=check)
    new_text = text
    for pin in pins:
        bad_pin, new_text = run_pin(pin, new_text, check=check)
        failed = failed or bad_pin
    for name, version in tools.items():
        failed = run_tool(name, version) or failed
    for name, version in pips.items():
        failed = run_pip(name, version, reqs) or failed
    for path in locks:
        failed = run_lock(path) or failed
    if not names:
        failed = run_mise(toml, mise_lockfile, check=check) or failed
        for dockerfile in dockerfiles:
            failed = run_pnpm(dockerfile, toml, mise_lockfile, check=check) or failed
    if pins_path and new_text != text:
        write_atomic(pins_path, new_text)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
