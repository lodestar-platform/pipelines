"""scripts/config_guard.py: no configuration file of the project switches a check off."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "config_guard.py"


def guard(tmp_path, kind, files, code):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8", newline="")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    summary = tmp_path / "summary"
    done = subprocess.run(
        [sys.executable, str(SCRIPT), kind],
        cwd=repo,
        env={**os.environ, "GITHUB_STEP_SUMMARY": str(summary)},
        capture_output=True,
        text=True,
    )
    assert done.returncode == code, done.stdout + done.stderr
    return done, summary.read_text() if summary.exists() else ""


@pytest.mark.parametrize("name", [".hadolint.yaml", ".hadolint.yml"])
@pytest.mark.parametrize(
    "text",
    [
        "no-fail: true\n",
        "no-fail: True\n",
        "no-fail: TRUE\n",
        'no-fail: !!bool "true"\n',
        '{"no-fail": true}\n',
        "a: &x true\nno-fail: *x\n",
        "failure-threshold: none\n",
        "failure-threshold: 'none'\n",
        "failure-threshold: ignore\n",
        "no-fail: false\nno-fail: true\n",
        "no-fail: [\n",
        "- no-fail\n",
        "---\n---\nno-fail: true\n",
    ],
)
def test_hadolint_cannot_be_switched_off(tmp_path, name, text):
    done, _ = guard(tmp_path, "hadolint", {name: text}, 1)
    assert name in done.stderr


def test_what_hadolint_ignores_is_named(tmp_path):
    text = "no-fail: false\nignored: [DL3007]\noverride:\n  style: [DL3008]\n"
    text += "failure-threshold: error\n"
    _, summary = guard(tmp_path, "hadolint", {".hadolint.yaml": text}, 0)
    for word in ("DL3007", "DL3008", "error"):
        assert word in summary


@pytest.mark.parametrize("kind", ["hadolint", "shellcheck"])
def test_without_a_file_nothing_is_said(tmp_path, kind):
    done, summary = guard(tmp_path, kind, {"a": "1\n"}, 0)
    assert done.stdout == "" and summary == ""


@pytest.mark.parametrize("name", [".shellcheckrc", "shellcheckrc", "a/b/.shellcheckrc"])
@pytest.mark.parametrize(
    "text",
    [
        "disable=all\n",
        'disable="all"\n',
        "disable='all'\n",
        "disable=SC2086,all\n",
        "  disable=all # why\n",
        "shell=sh disable=all\n",
        "disable=SC0000-SC9999\n",
        "disable=2000-2999\n",
        "source-path=a#b disable=all\n",
        'source-path="x"disable=all\n',
        "disable=SC2086 # disable=all\n",
        "disable=\n",
        "# disable=all\n",
        "source-path=a\r# disable=all\n",
        "source-path=a\x0b# disable=all\n",
    ],
)
def test_shellcheck_cannot_be_switched_off(tmp_path, name, text):
    done, _ = guard(tmp_path, "shellcheck", {name: text}, 1)
    assert name in done.stderr


def test_a_link_as_shellcheckrc_is_refused(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".shellcheckrc").symlink_to("x")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    done = subprocess.run(
        [sys.executable, str(SCRIPT), "shellcheck"], cwd=repo, capture_output=True, text=True
    )
    assert done.returncode == 1 and "link" in done.stderr


def test_what_shellcheck_disables_and_the_relaxed_folders_are_named(tmp_path):
    files = {
        ".shellcheckrc": "# why\ndisable=SC2086,SC2154 # as well\n",
        "scripts/ci/shell-lint-relaxed.txt": "# c\nscripts/old\n",
    }
    _, summary = guard(tmp_path, "shellcheck", files, 0)
    for word in ("SC2086", "SC2154", "scripts/old"):
        assert word in summary


CT = ".github/ct.yaml"
BOTH = "lint-conf: l.yaml\nchart-yaml-schema: s.yaml\n"


@pytest.mark.parametrize(
    "text",
    [
        "additional-commands: [true]\n",
        "Additional-Commands: [true]\n",
        "helm-lint-extra-args: --help\n",
        "helm-extra-args: --help\n",
        "helm-repo-extra-args: []\n",
        "helm-dependency-extra-args: []\n",
        "excluded-charts: [app]\n",
        "exclude-deprecated: true\n",
        "something-new: 1\n",
        "a: [\n",
    ],
)
def test_ct_takes_no_key_that_runs_or_skips(tmp_path, text):
    done, _ = guard(tmp_path, "ct", {CT: text}, 1)
    assert CT in done.stderr


@pytest.mark.parametrize(
    "lint",
    [
        "ignore: ['*']\n",
        "ignore-from-file: x\n",
        "rules:\n  colons:\n    ignore: ['*']\n",
        "extends: more.yaml\n",
        "rules: [\n",
    ],
)
def test_yamllint_cannot_be_told_to_ignore(tmp_path, lint):
    files = {CT: BOTH, "l.yaml": lint, "more.yaml": "ignore: ['*']\n"}
    done, _ = guard(tmp_path, "ct", files, 1)
    assert "yaml: " in done.stderr and CT not in done.stderr


@pytest.mark.parametrize("missing", ["lint-conf", "chart-yaml-schema"])
@pytest.mark.parametrize("given", ["", "KEY:\n", 'KEY: ""\n', "KEY: [a]\n"])
def test_ct_finds_no_file_by_itself(tmp_path, missing, given):
    kept = "".join(x for x in BOTH.splitlines(True) if not x.startswith(missing))
    files = {CT: kept + given.replace("KEY", missing), "l.yaml": "extends: default\n"}
    done, _ = guard(tmp_path, "ct", files, 1)
    assert missing in done.stderr


def test_ct_without_a_configuration_is_refused(tmp_path):
    guard(tmp_path, "ct", {".ct/lintconf.yaml": "ignore: ['*']\n"}, 1)


def test_what_ct_and_yamllint_relax_is_named(tmp_path):
    files = {
        CT: "lint-conf: l.yaml\nchart-yaml-schema: s.yaml\nvalidate-yaml: false\n",
        "l.yaml": "extends: relaxed\nrules:\n  colons: disable\n  indentation: {level: warning}\n",
    }
    _, summary = guard(tmp_path, "ct", files, 0)
    for word in ("s.yaml", "relaxed", "colons", "indentation", "validate-yaml"):
        assert word in summary


def test_the_template_s_own_settings_pass(tmp_path):
    text = "lint-conf: l.yaml\nchart-yaml-schema: s\nvalidate-maintainers: false\n"
    text += "check-version-increment: false\n"
    files = {CT: text, "l.yaml": "extends: default\nrules:\n  line-length: disable\n"}
    guard(tmp_path, "ct", files, 0)
