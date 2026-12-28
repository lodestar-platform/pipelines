"""The Renovate preset a project extends (renovate/default.json5): what it does to an update."""

import json
import re
from pathlib import Path

import pytest

PRESET = Path(__file__).resolve().parents[1] / "renovate" / "default.json5"
TEXT = PRESET.read_text()
# The file is JSON with comment lines alone, so the standard library reads it.
CONFIG = json.loads("\n".join(x for x in TEXT.splitlines() if not x.lstrip().startswith("//")))

# A package: what Renovate knows of a dependency before the preset's own rules.
WORKFLOW = {"name": "lodestar-platform/pipelines", "datasource": "github-tags"}
CHART = {"name": "ghcr.io/lodestar-platform/charts/app-lib", "datasource": "docker"}
ACTION = {"name": "actions/checkout", "datasource": "github-tags"}
IMAGE = {"name": "postgres", "datasource": "docker"}
PYTHON = {"name": "fastapi", "datasource": "pypi"}
NPM = {"name": "next", "datasource": "npm"}


def matches(pattern: str, name: str) -> bool:
    regex = re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    return pattern == "*" or re.fullmatch(regex, name) is not None


def outcome(package: dict, update: str) -> dict:
    """The settings of one update: packageRules in order, a later match wins."""
    top = {k: v for k, v in CONFIG.items() if k not in ("packageRules", "extends")}
    # The two presets in `extends` pin actions and images by digest.
    result = top | {"pinDigests": package["datasource"] in ("github-tags", "docker")}
    for rule in CONFIG["packageRules"]:
        matchers = {k for k in rule if k.startswith("match")}
        known = {"matchPackageNames", "matchUpdateTypes", "matchDepNames"}
        assert matchers <= known, "teach outcome() this one"
        if package["name"] not in rule.get("matchDepNames", [package["name"]]):
            continue
        names = rule.get("matchPackageNames", ["*"])
        if not any(matches(p, package["name"]) for p in names):
            continue
        if update not in rule.get("matchUpdateTypes", [update]):
            continue
        result |= {k: v for k, v in rule.items() if k not in matchers | {"description"}}
    return result


def allowed(result: dict, version: str) -> bool:
    pattern = result.get("allowedVersions")
    return pattern is None or re.search(pattern.strip("/"), version) is not None


@pytest.mark.parametrize("package", [WORKFLOW, CHART], ids=["workflow", "chart"])
@pytest.mark.parametrize("update", ["patch", "minor", "major"])
def test_our_release_comes_at_once_and_by_final_tag(package, update):
    result = outcome(package, update)
    assert result["minimumReleaseAge"] is None
    assert result["pinDigests"] is False
    assert result["schedule"] == ["at any time"]
    assert result["ignoreUnstable"] is True
    for version in ("v1.2.3", "1.2.3", "v10.0.12"):
        assert allowed(result, version), version
    for version in ("v1.2.3-rc", "v1.2.3-rc.1", "v1", "v1.2", "main", "a" * 40):
        assert not allowed(result, version), version


@pytest.mark.parametrize("package", [ACTION, IMAGE, PYTHON, NPM], ids=lambda p: p["name"])
def test_every_other_release_is_seven_days_old(package):
    result = outcome(package, "minor")
    assert result["minimumReleaseAge"] == "7 days"
    assert result["minimumReleaseAgeBehaviour"] == "timestamp-required"
    assert result["internalChecksFilter"] == "strict"
    assert result["pinDigests"] is (package["datasource"] in ("github-tags", "docker"))
    assert "allowedVersions" not in result


@pytest.mark.parametrize("package", [WORKFLOW, ACTION, IMAGE, PYTHON, NPM], ids=lambda p: p["name"])
def test_updates_are_grouped_but_a_major_is_alone(package):
    group = "lodestar releases" if package is WORKFLOW else "minor and patch updates"
    assert outcome(package, "minor")["groupName"] == group
    assert outcome(package, "patch")["groupName"] == group
    assert outcome(package, "major")["groupName"] is None


@pytest.mark.parametrize("package", [WORKFLOW, ACTION, PYTHON], ids=lambda p: p["name"])
def test_every_title_is_fix_deps(package):
    result = outcome(package, "patch")
    assert (result["semanticCommitType"], result["semanticCommitScope"]) == ("fix", "deps")


def test_helm3_of_a_project_stays_on_3():
    """A project that pins a second Helm, as the alias helm3, keeps it on 3.x."""
    helm3 = {"name": "helm3", "datasource": "github-releases"}
    assert outcome(helm3, "major")["allowedVersions"] == "<4"
    for name in ("helm4", "helm/helm", "aqua:helm/helm"):
        other = {"name": name, "datasource": "github-tags"}
        assert "allowedVersions" not in outcome(other, "major")


def test_nothing_merges_by_itself():
    def walk(value):
        if isinstance(value, dict):
            assert value.get("automerge", False) is False
            value = list(value.values())
        if isinstance(value, list):
            for item in value:
                walk(item)

    walk(CONFIG)
    assert CONFIG["automerge"] is False
    assert CONFIG["extends"] == [
        "config:recommended",
        "helpers:pinGitHubActionDigests",
        "docker:pinDigests",
    ]


def test_a_chart_s_committed_package_changes_with_its_lock():
    assert CONFIG["postUpdateOptions"] == ["helmUpdateSubChartArchives"]
    assert not any("postUpdateOptions" in rule for rule in CONFIG["packageRules"])


def test_a_template_answers_file_is_left_to_the_template_updates():
    assert CONFIG["copier"] == {"enabled": False}


def test_the_preset_carries_no_secret_and_no_host():
    for word in ("hostRules", "token", "password", "encrypted", "registryUrl"):
        assert word.lower() not in json.dumps(CONFIG).lower(), word
    assert "://" not in json.dumps({k: v for k, v in CONFIG.items() if k != "$schema"})
