"""Tests for ``.github/scripts/container_matrix.py`` (manifest renderer and version policy)."""

# ruff: noqa: E501  (one manifest per line)
from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import cast

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / ".github" / "scripts" / "container_matrix.py"
SHA = "0123456789abcdef0123456789abcdef01234567"
RUNNERS = """\
runners:
  linux/amd64: ubuntu-24.04
  linux/arm64: ubuntu-24.04-arm
"""
MANIFEST = (
    RUNNERS
    + """\
schema_version: 1
version:
  baseline: version-file
images:
  - id: backend
    repository: "ghcr.io/${OWNER}/${REPO}/backend"
    dockerfile: Dockerfile.backend
    context: .
    platforms: [linux/amd64, linux/arm64]
    build_args:
      VERSION: "${VERSION}"
  - id: web
    repository: "ghcr.io/${OWNER}/${REPO}/web"
    dockerfile: Dockerfile.web
    context: .
    build_args: {}
"""
)
BASE_ENV = {
    "GITHUB_REPOSITORY_OWNER": "Acme-Org",
    "GITHUB_REPOSITORY": "Acme-Org/My-Service",
    "GITHUB_REF_NAME": "main",
    "GITHUB_REF_TYPE": "branch",
    "GITHUB_SHA": SHA,
    "HEALTHCHECK_EXEMPT_IDS": "frontend-astro waf",
}


Runner = Callable[..., "Result"]


class Result:
    def __init__(self, proc: subprocess.CompletedProcess[str], out_file: Path) -> None:
        self.code = proc.returncode
        self.stdout = proc.stdout
        self.stderr = proc.stderr
        self.out_file = out_file

    @property
    def outputs(self) -> dict[str, str]:
        text = self.out_file.read_text() if self.out_file.exists() else ""
        return dict(line.split("=", 1) for line in text.splitlines())


@pytest.fixture
def run(tmp_path: Path) -> Runner:
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "container-images.yml").write_text(MANIFEST)
    project(tmp_path)
    out_file = tmp_path / "out.txt"

    def _run(
        *args: str,
        env: dict[str, str | None] | None = None,
        version_file: str | None = None,
        manifest: str | None = None,
        with_runners: bool = True,
        use_output_file: bool = True,
    ) -> Result:
        if version_file is not None:
            (tmp_path / "VERSION").write_text(version_file)
        if manifest is not None:
            head = RUNNERS if with_runners and "runners:" not in manifest else ""
            (tmp_path / ".github" / "container-images.yml").write_text(head + manifest)
        full: dict[str, str] = {**BASE_ENV, "PATH": "/usr/bin:/bin"}
        if use_output_file:
            full["GITHUB_OUTPUT"] = str(out_file)
        for key, val in (env or {}).items():
            if val is None:
                full.pop(key, None)
            else:
                full[key] = val
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(tmp_path), *args],
            env=full,
            capture_output=True,
            text=True,
            check=False,
        )
        return Result(proc, out_file)

    return _run


def project(root: Path, *files: str) -> None:
    """A git project with the tracked Dockerfiles the manifests of these tests name."""
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for name in ("Dockerfile", "Dockerfile.backend", "Dockerfile.web", *files):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("FROM scratch\n")
        subprocess.run(["git", "-C", str(root), "add", "-f", name], check=True)


def refused(res: Result, needle: str) -> None:
    assert res.code != 0
    assert "Traceback" not in res.stderr
    assert needle in res.stderr


def test_main_branch_policy(run: Runner) -> None:
    res = run("--matrix", version_file="1.2.3\n")
    assert res.code == 0, res.stderr
    assert {k: v for k, v in res.outputs.items() if k != "platform_matrix"} == {
        "version": "1.2.3",
        "channel": "main",
        "image_tag": "1.2.3-main-0123456",
        "immutable": "false",
        "prerelease": "false",
        "arm64": "false",
    }


def test_missing_version_file_defaults_to_zero(run: Runner) -> None:
    assert run("--matrix").outputs["image_tag"] == "0.0.0-main-0123456"


def test_tag_overrides_baseline(run: Runner) -> None:
    env = {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": "v2.0.1"}
    res = run("--matrix", env=env, version_file="1.2.3")
    assert {k: v for k, v in res.outputs.items() if k != "platform_matrix"} == {
        "version": "2.0.1",
        "channel": "prod",
        "image_tag": "2.0.1-prod-0123456",
        "immutable": "true",
        "prerelease": "false",
        "arm64": "false",
    }


def test_tag_with_build_metadata_is_docker_safe(run: Runner) -> None:
    env = {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": "v2.0.1-rc.1+build5"}
    assert run("--matrix", env=env).outputs["version"] == "2.0.1-rc.1-build5"


@pytest.mark.parametrize(
    ("tag", "prerelease"),
    [
        ("v1.2.3", "false"),
        ("v1.2.3+build-5", "false"),  # build metadata, even with a dash, is no pre-release
        ("v1.2.3-rc.1", "true"),
        ("v2.0.0-rc1", "true"),
        ("v1.2.3-rc.1+build5", "true"),
    ],
)
def test_prerelease_is_a_tag_with_a_semver_pre_release_suffix(
    run: Runner, tag: str, prerelease: str
) -> None:
    env = {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": tag}
    assert run("--matrix", env=env).outputs["prerelease"] == prerelease


@pytest.mark.parametrize("tag", ["2.0.1", "v2", "vx.y.z", "v1.2.3;rm", "v1.2.3\n"])
def test_bad_tag_refused(run: Runner, tag: str) -> None:
    env = {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": tag}
    refused(run("--matrix", env=env), "tag")


def test_other_branch_uses_sanitised_channel(run: Runner) -> None:
    env = {"GITHUB_REF_NAME": "feature/Add Thing_with-a-very-long-name"}
    res = run("--matrix", env=env, version_file="0.3.0")
    assert res.outputs["channel"] == "feature-Add-Thing_wi"
    assert res.outputs["image_tag"] == "0.3.0-feature-Add-Thing_wi-0123456"
    assert res.outputs["immutable"] == "false"


def test_pull_request_ref_is_a_branch_channel(run: Runner) -> None:
    assert run("--matrix", env={"GITHUB_REF_NAME": "12/merge"}).outputs["channel"] == "12-merge"


@pytest.mark.parametrize("content", ["not-a-version", "1.2", "v1.2.3", "1.2.3 4", ""])
def test_bad_version_file_refused(run: Runner, content: str) -> None:
    refused(run("--matrix", version_file=content), "VERSION")


@pytest.mark.parametrize("name", ["GITHUB_REF_NAME", "GITHUB_REF_TYPE", "GITHUB_SHA"])
def test_missing_ref_env_refused(run: Runner, name: str) -> None:
    refused(run("--matrix", env={name: None}), name)


def test_bad_sha_refused(run: Runner) -> None:
    refused(run("--matrix", env={"GITHUB_SHA": "xyz"}), "GITHUB_SHA")


def test_bad_ref_type_refused(run: Runner) -> None:
    refused(run("--matrix", env={"GITHUB_REF_TYPE": "other"}), "GITHUB_REF_TYPE")


def test_matrix_shape_and_repository_lowercased(run: Runner) -> None:
    res = run("--matrix", version_file="1.2.3")
    matrix = json.loads(res.stdout.splitlines()[0])
    assert list(matrix) == ["include"]
    first = matrix["include"][0]
    assert list(first) == ["id", "repository", "dockerfile", "context", "build_args", "platforms"]
    assert first == {
        "id": "backend",
        "repository": "ghcr.io/acme-org/my-service/backend",
        "dockerfile": "Dockerfile.backend",
        "context": ".",
        "build_args": {"VERSION": "1.2.3"},
        "platforms": ["linux/amd64"],
    }
    assert [i["id"] for i in matrix["include"]] == ["backend", "web"]


@pytest.mark.parametrize("name", ["GITHUB_REPOSITORY_OWNER", "GITHUB_REPOSITORY"])
def test_missing_owner_or_repo_refused(run: Runner, name: str) -> None:
    refused(run("--matrix", env={name: None}), name)


def test_outputs_go_to_stdout_without_github_output(run: Runner) -> None:
    res = run("--matrix", use_output_file=False)
    assert res.code == 0
    assert "image_tag=0.0.0-main-0123456" in res.stdout.splitlines()
    assert not res.out_file.exists()


def test_github_output_is_appended(run: Runner) -> None:
    first = run("--matrix")
    first.out_file.write_text("earlier=1\n")
    res = run("--matrix")
    assert res.outputs["earlier"] == "1"
    assert res.outputs["version"] == "0.0.0"


def test_multiline_version_file_refused_by_the_version_validator(run: Runner) -> None:
    # This hits the VERSION validator; test_emit_refuses_newlines covers format_outputs.
    refused(run("--matrix", version_file="1.2.3\n9.9.9"), "VERSION")


def test_emit_refuses_newlines() -> None:
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import container_matrix  # noqa: PLC0415
    finally:
        sys.path.remove(str(SCRIPT.parent))
    with pytest.raises(container_matrix.InputError, match="newline"):
        container_matrix.format_outputs({"version": "1\nx=y"})


def test_deploy_matrix_select(run: Runner) -> None:
    res = run("--deploy-matrix", "--select", "web")
    assert res.code == 0, res.stderr
    ids = [i["id"] for i in json.loads(res.stdout)["include"]]
    assert ids == ["web"]
    res = run("--deploy-matrix", "--select", "web, backend")
    assert [i["id"] for i in json.loads(res.stdout)["include"]] == ["web", "backend"]


def test_deploy_matrix_unknown_id(run: Runner) -> None:
    refused(run("--deploy-matrix", "--select", "backend,nope"), "nope")


@pytest.mark.parametrize("sel", ["", " , "])
def test_deploy_matrix_empty_selection(run: Runner, sel: str) -> None:
    refused(run("--deploy-matrix", "--select", sel), "empty")


def test_deploy_matrix_requires_select(run: Runner) -> None:
    assert run("--deploy-matrix").code != 0


@pytest.mark.parametrize(
    ("manifest", "needle"),
    [
        ("images: [", "manifest"),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, platforms: []}\n",
            "platforms",
        ),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, platforms: [arm64]}\n",
            "platforms",
        ),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, platforms: x}\n",
            "platforms",
        ),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, platforms: [linux/s390x]}\n",
            "platforms",
        ),
        ("- just\n- a list\n", "manifest"),
        ("schema_version: 1\n", "images"),
        ("images: []\n", "images"),
        (
            "surprise: 1\nimages:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile}\n",
            "surprise",
        ),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, colour: red}\n",
            "colour",
        ),
        (
            (
                "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile}\n"
                "  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile}\n"
            ),
            "duplicate",
        ),
        (
            "images:\n  - {id: Bad_ID, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile}\n",
            "Bad_ID",
        ),
        ("images:\n  - {id: a, repository: ghcr.io/acme-org/r}\n", "dockerfile"),
        ("images:\n  - {id: a, repository: '${NOPE}/x', dockerfile: Dockerfile}\n", "NOPE"),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, build_args: [x]}\n",
            "build_args",
        ),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, distroless: yes please}\n",
            "distroless",
        ),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, run_env: [x]}\n",
            "run_env",
        ),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, run_env: {K: 1}}\n",
            "run_env",
        ),
        (
            "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, run_args: x}\n",
            "run_args",
        ),
        (
            "images:\n  - {id: waf, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, healthcheck_exempt: true}\n",
            "healthcheck_exempt",
        ),
        (
            "images:\n  - {id: waf, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, healthcheck_exempt: '  '}\n",
            "healthcheck_exempt",
        ),
    ],
)
def test_bad_manifest_refused(run: Runner, manifest: str, needle: str) -> None:
    refused(run("--matrix", manifest=manifest), needle)


@pytest.mark.parametrize("image_id", ["backend", "frontend", "a"])
def test_only_listed_images_may_be_exempt_from_the_healthcheck(run: Runner, image_id: str) -> None:
    manifest = (
        f"images:\n  - {{id: {image_id}, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile,"
        " healthcheck_exempt: flaky}\n"
    )
    refused(run("--matrix", manifest=manifest), "healthcheck_exempt")


def test_image_check_settings_are_accepted_and_not_rendered(run: Runner) -> None:
    manifest = (
        "images:\n  - {id: waf, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, distroless: true,"
        " run_env: {K: v}, run_args: ['--read-only'],"
        " healthcheck_exempt: probed by Kubernetes only}\n"
    )
    res = run("--matrix", manifest=manifest)
    assert res.code == 0, res.stderr
    entry = json.loads(res.stdout.splitlines()[0])["include"][0]
    assert set(entry) == {"id", "repository", "dockerfile", "context", "build_args", "platforms"}


def test_missing_manifest_refused(run: Runner, tmp_path: Path) -> None:
    (tmp_path / ".github" / "container-images.yml").unlink()
    refused(run("--matrix"), "container-images.yml")


FORBIDDEN_RUN_ARGS = [
    "-p",
    "--publish",
    "-P",
    "--publish-all",
    "--privileged",
    "-v",
    "--volume",
    "--mount",
    "--network",
    "--net",
    "--pid",
    "--ipc",
    "--cap-add",
    "--device",
    "--security-opt",
]


def _forbidden_pairs() -> list[tuple[str, str]]:
    """Each flag with the forms it can take (long: separate or `=`; short: separate or attached)."""
    forms = {True: ("separate", "equals"), False: ("separate", "attached")}
    return [(f, form) for f in FORBIDDEN_RUN_ARGS for form in forms[f.startswith("--")]]


@pytest.mark.parametrize(("flag", "form"), _forbidden_pairs())
def test_run_args_that_widen_the_container_are_refused(run: Runner, flag: str, form: str) -> None:
    args = {"separate": [flag, "x"], "equals": [f"{flag}=x"], "attached": [f"{flag}x"]}[form]
    manifest = f"images:\n  - {{id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, run_args: {json.dumps(args)}}}\n"
    refused(run("--matrix", manifest=manifest), "run_args")


def test_harmless_run_args_are_accepted(run: Runner) -> None:
    manifest = (
        "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile,"
        " run_args: ['--read-only', '--tmpfs', '/tmp']}\n"
    )
    assert run("--matrix", manifest=manifest).code == 0


def _platform_matrix(res: Result) -> list[dict[str, object]]:
    assert res.code == 0, res.stderr
    return cast("list[dict[str, object]]", json.loads(res.outputs["platform_matrix"])["include"])


def test_unset_switch_builds_amd64_only_on_its_native_runner(run: Runner) -> None:
    res = run("--matrix", version_file="1.2.3")
    assert res.outputs["arm64"] == "false"
    legs = _platform_matrix(res)
    assert [(e["id"], e["platform"], e["runner"], e["slug"]) for e in legs] == [
        ("backend", "linux/amd64", "ubuntu-24.04", "linux-amd64"),
        ("web", "linux/amd64", "ubuntu-24.04", "linux-amd64"),
    ]
    assert "arm64" not in json.dumps(json.loads(res.stdout.splitlines()[0]))


@pytest.mark.parametrize("value", ["", "false", "TRUE", "1", "yes"])
def test_anything_but_true_keeps_arm64_off(run: Runner, value: str) -> None:
    res = run("--matrix", env={"BUILD_ARM64": value})
    assert res.outputs["arm64"] == "false"
    assert {e["platform"] for e in _platform_matrix(res)} == {"linux/amd64"}


def test_the_switch_adds_arm64_on_its_native_runner(run: Runner) -> None:
    res = run("--matrix", env={"BUILD_ARM64": "true"}, version_file="1.2.3")
    assert res.outputs["arm64"] == "true"
    legs = _platform_matrix(res)
    assert [(e["id"], e["platform"], e["runner"], e["slug"]) for e in legs] == [
        ("backend", "linux/amd64", "ubuntu-24.04", "linux-amd64"),
        ("backend", "linux/arm64", "ubuntu-24.04-arm", "linux-arm64"),
        ("web", "linux/amd64", "ubuntu-24.04", "linux-amd64"),
    ]
    first = json.loads(res.stdout.splitlines()[0])["include"][0]
    assert first["platforms"] == ["linux/amd64", "linux/arm64"]
    assert legs[1]["repository"] == "ghcr.io/acme-org/my-service/backend"
    assert legs[1]["build_args"] == {"VERSION": "1.2.3"}
    assert "platforms" not in legs[1]


def test_arm64_output_is_true_only_when_an_arm64_leg_is_rendered(run: Runner) -> None:
    manifest = "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile}\n"
    res = run("--matrix", manifest=manifest, env={"BUILD_ARM64": "true"})
    assert res.outputs["arm64"] == "false"  # the switch is on, but no image lists linux/arm64
    assert {e["platform"] for e in _platform_matrix(res)} == {"linux/amd64"}


def test_a_missing_runners_map_is_refused(run: Runner) -> None:
    manifest = "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile}\n"
    refused(run("--matrix", manifest=manifest, with_runners=False), "runners")


def test_an_image_without_amd64_cannot_build_with_the_switch_unset(run: Runner) -> None:
    manifest = "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile, platforms: [linux/arm64]}\n"
    refused(run("--matrix", manifest=manifest), "linux/amd64")
    assert run("--matrix", manifest=manifest, env={"BUILD_ARM64": "true"}).code == 0


ONE = "images:\n  - {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile%s}\n"


@pytest.mark.parametrize(
    ("extra", "needle"),
    [
        (", context: ../x", "context"),
        (", context: /etc", "context"),
        (", context: 'https://example.org/x.git'", "context"),
        (", context: '-'", "context"),
        (", context: out", "leads out"),
        (", context: github.com/evil/repo", "existing folder"),
        (", context: Dockerfile", "existing folder"),
        (", dockerfile_context: nowhere", "existing folder"),
        (", build_args: {TARGETARCH: x}", "may not set TARGETARCH"),
        (", build_args: {targetplatform: x}", "may not set targetplatform"),
        (", build_args: {TARGET: x}", "may not set TARGET"),
        (", build_args: {BUILDPLATFORM: x}", "may not set BUILDPLATFORM"),
        (", build_args: {buildos: x}", "may not set buildos"),
        (", build_args: {BuildArch: x}", "may not set BuildArch"),
        (", build_args: {BUILDVARIANT: x}", "may not set BUILDVARIANT"),
        (", build_args: {buildkit_syntax: evil/frontend}", "may not set buildkit_syntax"),
        (', run_args: ["--tmpfs", "/x\\n--privileged"]', "run_args"),
        (', run_args: ["--tmpfs=/x\\n--privileged"]', "run_args"),
        (', run_args: ["--tmpfs="]', "run_args"),
        (', run_args: ["--tmpfs", ""]', "run_args"),
        (", platforms: [linux/s390x]", "platforms"),
        (", dockerfile_context: ../x", "dockerfile_context"),
        (", build_args: {BUILDKIT_SYNTAX: evil/frontend}", "BUILDKIT_SYNTAX"),
        (", build_args: {'A B': x}", "build_args"),
        (', build_args: {A: "x\\nB=1"}', "build_args"),
        (', run_env: {A: "x\\ny"}', "run_env"),
        (', run_env: {"A=B": x}', "run_env"),
        (', run_args: ["--read-only\\n--privileged"]', "run_args"),
        (', run_args: ["evil/image"]', "run_args"),
        (', run_args: ["-dv/:/host"]', "run_args"),
        (', run_args: ["--env-file=/etc/passwd"]', "run_args"),
        (', run_args: ["--health-cmd=true"]', "run_args"),
        (', run_args: ["--tmpfs", "--privileged"]', "run_args"),
    ],
)
def test_input_of_a_pull_request_is_refused(run: Runner, tmp_path: Path, extra, needle) -> None:
    (tmp_path / "out").symlink_to(tmp_path.parent)
    refused(run("--matrix", manifest=ONE % extra), needle)


@pytest.mark.parametrize(
    "dockerfile",
    ["../Dockerfile", "/tmp/Dockerfile", "ci/build.txt", "Dockerfile.md", "tests/Dockerfile", "-f"],
)
def test_a_dockerfile_the_base_image_check_would_not_read_is_refused(run: Runner, dockerfile):
    manifest = (
        f"images:\n  - {{id: a, repository: ghcr.io/acme-org/r, dockerfile: '{dockerfile}'}}\n"
    )
    refused(run("--matrix", manifest=manifest), "dockerfile")


@pytest.mark.parametrize("repository", ["-r", "r r", "R/x", "r@sha256:1", "r\\nx"])
def test_a_repository_that_is_no_image_name_is_refused(run: Runner, repository) -> None:
    manifest = f'images:\n  - {{id: a, repository: "{repository}", dockerfile: Dockerfile}}\n'
    refused(run("--matrix", manifest=manifest), "repository")


def test_a_runner_label_with_other_characters_is_refused(run: Runner) -> None:
    manifest = 'runners: {linux/amd64: "x y"}\n' + ONE % ""
    refused(run("--matrix", manifest=manifest), "runner")


def test_a_version_too_long_for_an_image_tag_is_refused(run: Runner) -> None:
    refused(run("--matrix", version_file="1.2.3-" + "a" * 130), "image tag")


def test_no_exemption_without_the_callers_list(run: Runner) -> None:
    manifest = ONE.replace("id: a", "id: waf") % ", healthcheck_exempt: no probe"
    env = {"HEALTHCHECK_EXEMPT_IDS": None}
    refused(run("--matrix", env=env, manifest=manifest), "healthcheck_exempt")


@pytest.mark.parametrize("name", [".github/container-images.yml", "VERSION"])
def test_a_link_out_of_the_project_is_refused(run: Runner, tmp_path: Path, name: str) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.write_text(MANIFEST if name.endswith("yml") else "1.2.3\n")
    (tmp_path / name).unlink(missing_ok=True)
    (tmp_path / name).symlink_to(outside)
    refused(run("--matrix"), "leads out")


@pytest.mark.parametrize("content", [None, "schema_version: 1\nimages: []\n"])
def test_no_images_passes_only_when_the_caller_says_so(run: Runner, tmp_path: Path, content):
    path = tmp_path / ".github" / "container-images.yml"
    path.unlink() if content is None else path.write_text(content)
    assert run("--matrix").code == 2
    res = run("--matrix", "--no-images")
    assert res.code == 0, res.stderr
    assert json.loads(res.stdout.splitlines()[0]) == {"include": []}
    assert json.loads(res.outputs["platform_matrix"]) == {"include": []}


def test_no_images_beside_a_manifest_with_images_is_refused(run: Runner) -> None:
    refused(run("--matrix", "--no-images"), "lists images")


def test_the_project_is_project_root(tmp_path: Path) -> None:
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "container-images.yml").write_text(MANIFEST)
    project(tmp_path)
    env = {**BASE_ENV, "PATH": "/usr/bin:/bin", "PROJECT_ROOT": str(tmp_path)}

    def matrix() -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, str(SCRIPT), "--matrix"]
        return subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, cwd="/")

    assert matrix().returncode == 0
    env["PROJECT_ROOT"] = str(tmp_path / "none")
    proc = matrix()
    assert proc.returncode == 2 and "not a folder" in proc.stderr


@pytest.mark.parametrize(
    "dockerfile",
    ["sub/Dockerfile", "Dockerfile.untracked", "linked/Dockerfile", "Dockerfile.link",
     "./Dockerfile", "module/Dockerfile"],
)  # fmt: skip
def test_a_dockerfile_not_tracked_at_that_path_is_refused(run: Runner, tmp_path, dockerfile):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "dockerfile").write_text("FROM evil\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "sub"], check=True)
    (tmp_path / "Dockerfile.untracked").write_text("FROM evil\n")
    (tmp_path / "real").mkdir()
    (tmp_path / "real" / "Dockerfile").write_text("FROM evil\n")
    (tmp_path / "linked").symlink_to("real")
    (tmp_path / "Dockerfile.link").symlink_to("Dockerfile")
    module = tmp_path / "module"
    project(module)
    git = ["git", "-C", str(module), "-c", "user.name=t", "-c", "user.email=t@example.org"]
    subprocess.run([*git, "commit", "-qm", "i"], check=True)
    for name in ("real", "linked", "Dockerfile.link", "module"):
        subprocess.run(["git", "-C", str(tmp_path), "add", name], check=True, capture_output=True)
    manifest = f"images:\n  - {{id: a, repository: ghcr.io/acme-org/r, dockerfile: {dockerfile}}}\n"
    refused(run("--matrix", manifest=manifest), "dockerfile")


def test_every_dockerfile_the_matrix_accepts_is_one_the_base_image_check_reads(tmp_path: Path):
    names = [
        "Dockerfile", "Dockerfile.a.b", "Containerfile", "Containerfile.prod", "x.Dockerfile",
        "x.dockerfile", "a b/Dockerfile", "d/é.dockerfile", "Dockerfile.md", "Dockerfile.txt",
        "x.DockerFile", "dockerfile", "DOCKERFILE", "MyDockerfile", "Dockerfile-dev",
        "tests/Dockerfile", "a/tests/b/Dockerfile", "mytests/Dockerfile", "Dockerfile.MD",
        "build.txt", ".dockerfile", "Dockerfile.",
    ]  # fmt: skip
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    for name in names:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("FROM evil/unpinned:latest\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-f", "."], check=True)
    env = {"PATH": "/usr/bin:/bin", "PROJECT_ROOT": str(tmp_path)}
    check = REPO_ROOT / "infra" / "security" / "local" / "verify-base-images.sh"
    read = subprocess.run(
        ["bash", str(check)], env=env, capture_output=True, text=True, check=False
    )
    accepted = []
    for name in names:
        # a name PATH_RE refuses is not accepted, which is fine
        entry = json.dumps({"dockerfile": name, "context": "."})
        cmd = [sys.executable, str(SCRIPT), "--entry", entry]
        if subprocess.run(cmd, env=env, capture_output=True, check=False).returncode == 0:
            accepted.append(name)
    assert {"Dockerfile", "x.dockerfile", "Containerfile.prod", "mytests/Dockerfile"} <= set(
        accepted
    )
    assert read.returncode == 1
    for name in accepted:
        assert f"::error::{name}:1: " in read.stderr, name


def test_a_yaml_error_prints_the_problem_and_the_line_and_nothing_of_the_project(run: Runner):
    res = run("--matrix", manifest='images:\n  - "\r::set-output name=x::y\n')
    assert res.code == 2
    assert "::set-output" not in res.stderr and "line " in res.stderr
    assert res.stderr.count("\n") == 1
    res = run("--matrix", manifest="images: *secretword\n")
    assert res.code == 2 and "secretword" not in res.stderr and "line " in res.stderr


@pytest.mark.parametrize("label", ["self-hosted", "ubuntu-22.04", "x y"])
def test_a_runner_the_caller_did_not_allow_is_refused(run: Runner, label: str) -> None:
    manifest = f'runners: {{linux/amd64: "{label}"}}\n' + ONE % ""
    refused(run("--matrix", manifest=manifest), "runner")


def test_the_caller_chooses_the_runners(run: Runner) -> None:
    manifest = "runners: {linux/amd64: self-hosted}\n" + ONE % ""
    res = run("--matrix", manifest=manifest, env={"ALLOWED_RUNNERS": "self-hosted big"})
    assert res.code == 0, res.stderr


@pytest.mark.parametrize(
    "repository",
    ["ghcr.io/acme-org-evil/a", "ghcr.io/other/a", "docker.io/acme-org/a", "ghcr.io/acme-org", "a"],
)
def test_a_repository_outside_the_callers_prefix_is_refused(run: Runner, repository) -> None:
    manifest = f"images:\n  - {{id: a, repository: {repository}, dockerfile: Dockerfile}}\n"
    refused(run("--matrix", manifest=manifest), "repository")


@pytest.mark.parametrize("prefix", ["registry.example/team/", "registry.example/team"])
def test_the_caller_chooses_the_prefix_and_it_ends_at_a_slash(run: Runner, prefix) -> None:
    env = {"ALLOWED_REPOSITORY_PREFIX": prefix}
    ok = "images:\n  - {id: a, repository: registry.example/team/a, dockerfile: Dockerfile}\n"
    assert run("--matrix", env=env, manifest=ok).code == 0
    refused(run("--matrix", env=env, manifest=ok.replace("team/", "team-evil/")), "repository")


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("GITHUB_REPOSITORY_OWNER", "a b"),
        ("GITHUB_REPOSITORY", "a/b c"),
        ("GITHUB_REPOSITORY", "a/.."),
    ],
)
def test_an_owner_or_repository_name_with_other_characters_is_refused(run: Runner, name, value):
    refused(run("--matrix", env={name: value}), f"{name} does not give a valid name")


def test_a_control_character_in_an_exemption_reason_is_refused(run: Runner) -> None:
    manifest = ONE.replace("id: a", "id: waf") % ', healthcheck_exempt: "x\\n::warning::y"'
    refused(run("--matrix", manifest=manifest), "healthcheck_exempt")


def test_dump_prints_only_the_images(run: Runner) -> None:
    res = run("--dump", manifest="version: 2026-01-01\n" + ONE % "")
    assert res.code == 0, res.stderr
    assert list(json.loads(res.stdout)) == ["images"]


@pytest.mark.parametrize(
    "manifest",
    [
        "1: x\nsurprise: y\n" + ONE % "",
        "images:\n  - {1: x, colour: red}\n",
        "version: &a [*a]\n" + ONE % "",
        "images: &a [*a]\n",
        "&a {images: *a}\n",
        "images: " + "[" * 3000 + "]" * 3000 + "\n",
    ],
)
def test_mixed_or_self_referencing_input_ends_in_a_clean_error_or_a_clean_dump(run, manifest):
    res = run("--dump", manifest=manifest)
    assert "Traceback" not in res.stderr
    assert res.code in (0, 2), res.stderr
    if res.code == 0:
        assert list(json.loads(res.stdout)) == ["images"]


@pytest.mark.parametrize(
    "manifest",
    [
        "images: []\n" + ONE % "",
        ONE % ", dockerfile: Dockerfile.web",
        ONE % ", run_env: {A: x, A: y}",
    ],
)
def test_a_key_given_twice_is_refused(run: Runner, manifest: str) -> None:
    refused(run("--matrix", manifest=manifest), "duplicate key")


def test_a_merge_key_may_still_be_overridden(run: Runner) -> None:
    manifest = (
        "images:\n  - &i {id: a, repository: ghcr.io/acme-org/r, dockerfile: Dockerfile}\n"
        "  - {<<: *i, id: b}\n"
    )
    res = run("--matrix", manifest=manifest)
    assert res.code == 0, res.stderr
