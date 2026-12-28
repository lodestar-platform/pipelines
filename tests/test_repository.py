"""The repository's own settings: the actionlint ignores and the tool pins."""

import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".github" / "actionlint.yaml"
WORKFLOW = """\
name: T
on: push
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - uses: $/.github/actions/x
      - uses: $/.github/actions/a/b
      - env:
          A: ${{ job.workflow_repository }} ${{ job.workflow_sha }}
          B: ${{ job.workflow_ref }} ${{ job.workflow_file_path }}
        run: echo "$A $B"
"""


def actionlint(tmp_path: Path, text: str) -> subprocess.CompletedProcess[str]:
    workflow = tmp_path / ".github" / "workflows" / "t.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(text)
    return subprocess.run(
        ["actionlint", "-config-file", str(CONFIG), str(workflow)],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        check=False,
    )


def test_the_two_new_github_forms_are_accepted(tmp_path):
    result = actionlint(tmp_path, WORKFLOW)
    assert result.returncode == 0, result.stdout


def test_other_errors_are_still_found(tmp_path):
    extra = (
        "      - uses: actions/checkout\n"
        "      - uses: $/elsewhere\n"
        "      - run: echo ${{ job.nonsense }} ${{ job.workflow_other }}\n"
        "      - run: echo ${{ github.workflow_sha_typo }}\n"
    )
    result = actionlint(tmp_path, WORKFLOW + extra)
    assert result.returncode == 1
    for word in ("actions/checkout", "$/elsewhere", "nonsense", "workflow_other", "_typo"):
        assert word in result.stdout


def test_every_tool_is_locked_for_both_platforms():
    tools = tomllib.loads((ROOT / "mise.toml").read_text())["tools"]
    lock = tomllib.loads((ROOT / "mise.lock").read_text())["tools"]
    assert sorted(tools) == sorted(lock)
    for name, version in tools.items():
        (entry,) = lock[name]
        # A tool with options is a table that holds its version.
        assert entry["version"] == (version["version"] if isinstance(version, dict) else version)
        for platform in ("linux-x64", "macos-arm64"):
            assert entry[f"platforms.{platform}"]["checksum"].startswith("sha256:")


def test_ci_ok_needs_every_other_job():
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]
    assert sorted(jobs["ci-ok"]["needs"]) == sorted(set(jobs) - {"ci-ok"})


def test_renovate_updates_every_pin_of_the_scanner_configuration():
    path = "infra/security/config.yaml"
    text = (ROOT / path).read_text()
    found = {}
    for manager in json.loads((ROOT / "renovate.json").read_text())["customManagers"]:
        patterns = [p.strip("/") for p in manager["managerFilePatterns"]]
        if not any(re.search(p, path) for p in patterns):
            continue
        for expression in manager["matchStrings"]:
            for match in re.finditer(expression.replace("(?<", "(?P<"), text):
                found[match["depName"]] = match["currentValue"]
    config = yaml.safe_load(text)
    pins = {**config["tools"], **config["tools_pip"]}
    image, tag = config["dast"]["zap_image"].split("@")[0].rsplit(":", 1)
    assert sorted(found.values()) == sorted([*pins.values(), tag])
    assert image in found
    assert {name.rsplit("/", 1)[-1] for name in found} >= set(pins)


def test_the_framework_files_of_kubescape_are_one_release_that_renovate_sees():
    text = (ROOT / "tools/pins.tsv").read_text()
    rows = [line.split("\t") for line in text.splitlines() if line.startswith("kubescape-")]
    assert sorted(row[0] for row in rows) == [
        "kubescape-inputs",
        "kubescape-mitre",
        "kubescape-nsa",
    ]
    assert len({row[1] for row in rows}) == 1
    assert all(f"/download/{row[1]}/" in row[3] for row in rows)
    found = [
        match["depName"]
        for manager in json.loads((ROOT / "renovate.json").read_text())["customManagers"]
        if any("pins" in pattern for pattern in manager["managerFilePatterns"])
        for expression in manager["matchStrings"]
        for match in re.finditer(expression.replace("(?<", "(?P<"), text)
        if "depName" in match.groupdict()
    ]
    assert found.count("kubescape/regolibrary") == 3


def test_renovate_keeps_helm3_current_and_on_3():
    """Renovate's mise manager cannot read an alias: a regex manager moves the line, below 4."""
    config = json.loads((ROOT / "renovate.json").read_text())
    text = (ROOT / "mise.toml").read_text()
    found = [
        (match["depName"], match["currentValue"], manager)
        for manager in config["customManagers"]
        if any(re.search(p.strip("/"), "mise.toml") for p in manager["managerFilePatterns"])
        for expression in manager["matchStrings"]
        for match in re.finditer(expression.replace("(?<", "(?P<"), text)
    ]
    ((name, version, manager),) = found
    assert name == "helm3" and version.startswith("3.")
    assert (manager["datasourceTemplate"], manager["packageNameTemplate"]) == (
        "github-releases",
        "helm/helm",
    )
    rules = [r for r in config["packageRules"] if r.get("matchDepNames") == ["helm3"]]
    assert [r["allowedVersions"] for r in rules if "allowedVersions" in r] == ["<4"]
    assert [r["matchManagers"] for r in rules if r.get("enabled") is False] == [["mise"]]


@pytest.mark.parametrize("tool", ["checkov", "guarddog"])
def test_the_lock_file_of_a_python_scanner_has_the_pinned_version_and_hashes(tool):
    pinned = yaml.safe_load((ROOT / "infra/security/config.yaml").read_text())["tools_pip"][tool]
    lines = (ROOT / f"tools/requirements/{tool}.txt").read_text().splitlines()
    packages = [i for i, line in enumerate(lines) if line and line[0] not in " #"]
    assert f"{tool}=={pinned} \\" in lines
    assert all("--hash=sha256:" in lines[i + 1] for i in packages)
